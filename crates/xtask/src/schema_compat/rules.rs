// SPDX-License-Identifier: Apache-2.0

//! Schema compatibility rules and verdict evaluation.
//!
//! Adding a new rule requires implementing one check function and registering it in [`RULES`].

use super::model::{Node, NormalizedSchema};

/// Classification of a schema change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Backward-incompatible within a major version; requires a major bump.
    Breaking,
    /// Backward-compatible addition; requires a minor bump.
    Addition,
    /// Stability or forward-compatibility policy violation; always fails.
    Policy,
}

impl Severity {
    /// Short fix hint shown in failure diagnostics.
    pub fn fix_hint(self) -> &'static str {
        match self {
            Severity::Breaking => "bump major version",
            Severity::Addition => "bump minor version",
            Severity::Policy => "update policy or revert change",
        }
    }
}

/// A single compatibility finding produced by a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub path: String,
    pub detail: String,
}

impl Finding {
    pub fn new(severity: Severity, path: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            rule_id: "",
            severity,
            path: path.into(),
            detail: detail.into(),
        }
    }
}

/// Signature of a rule check function.
#[derive(Clone, Copy)]
pub enum RuleCheck {
    /// Runs once across the full normalized baseline and current schemas.
    Schema(fn(&NormalizedSchema, &NormalizedSchema) -> Vec<Finding>),
    /// Runs for every path present in both baseline and current schemas.
    #[allow(dead_code, reason = "used by node-level rules added in follow-up PRs")]
    Node(fn(&str, &Node, &Node) -> Vec<Finding>),
}

/// Registered compatibility rule.
pub struct Rule {
    pub id: &'static str,
    pub check: RuleCheck,
}

/// All registered schema compatibility rules.
pub const RULES: &[Rule] = &[
    Rule {
        id: "PROPERTY_NO_DELETE",
        check: RuleCheck::Schema(property_no_delete),
    },
    Rule {
        id: "PROPERTY_ADDED",
        check: RuleCheck::Schema(property_added),
    },
];

/// Runs all registered rules against `old` and `new`.
pub fn run_rules(old: &NormalizedSchema, new: &NormalizedSchema) -> Vec<Finding> {
    let mut findings = vec![];
    for rule in RULES {
        let mut rule_findings = match rule.check {
            RuleCheck::Schema(check) => check(old, new),
            RuleCheck::Node(check) => {
                let mut out = vec![];
                for (path, old_node) in &old.nodes {
                    if let Some(new_node) = new.nodes.get(path) {
                        out.extend(check(path, old_node, new_node));
                    }
                }
                out
            }
        };
        for f in &mut rule_findings {
            if f.rule_id.is_empty() {
                f.rule_id = rule.id;
            }
        }
        findings.extend(rule_findings);
    }
    findings
}

/// Filters findings down to those that fail given `baseline_ver` and `current_ver`.
pub fn failing_findings(
    findings: Vec<Finding>,
    baseline_ver: (u64, u64),
    current_ver: (u64, u64),
) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|f| match f.severity {
            Severity::Breaking => current_ver.0 <= baseline_ver.0,
            Severity::Addition => current_ver <= baseline_ver,
            Severity::Policy => true,
        })
        .collect()
}

fn property_no_delete(old: &NormalizedSchema, new: &NormalizedSchema) -> Vec<Finding> {
    let old_paths = old.property_paths();
    let new_paths = new.property_paths();
    old_paths
        .difference(&new_paths)
        .map(|path| Finding::new(Severity::Breaking, path, "property removed"))
        .collect()
}

fn property_added(old: &NormalizedSchema, new: &NormalizedSchema) -> Vec<Finding> {
    let old_paths = old.property_paths();
    let new_paths = new.property_paths();
    new_paths
        .difference(&old_paths)
        .map(|path| Finding::new(Severity::Addition, path, "property added"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_compat::model::normalize;
    use serde_json::json;

    #[test]
    fn test_property_no_delete_and_verdict() {
        let old = normalize(&json!({
            "properties": { "a": { "type": "string" }, "b": { "type": "string" } }
        }));
        let new = normalize(&json!({
            "properties": { "a": { "type": "string" } }
        }));
        let findings = run_rules(&old, &new);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "PROPERTY_NO_DELETE");
        assert_eq!(findings[0].severity, Severity::Breaking);
        assert_eq!(findings[0].path, "b");

        assert_eq!(failing_findings(findings.clone(), (2, 0), (2, 1)).len(), 1);
        assert!(failing_findings(findings, (2, 0), (3, 0)).is_empty());
    }

    #[test]
    fn test_property_added_and_verdict() {
        let old = normalize(&json!({
            "properties": { "a": { "type": "string" } }
        }));
        let new = normalize(&json!({
            "properties": { "a": { "type": "string" }, "b": { "type": "string" } }
        }));
        let findings = run_rules(&old, &new);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "PROPERTY_ADDED");
        assert_eq!(findings[0].severity, Severity::Addition);
        assert_eq!(findings[0].path, "b");

        assert_eq!(failing_findings(findings.clone(), (2, 0), (2, 0)).len(), 1);
        assert!(failing_findings(findings, (2, 0), (2, 1)).is_empty());
    }

    #[test]
    fn test_policy_finding_always_fails() {
        let findings = vec![Finding {
            rule_id: "TEST_POLICY",
            severity: Severity::Policy,
            path: "x".to_owned(),
            detail: "policy violation".to_owned(),
        }];
        assert_eq!(failing_findings(findings, (2, 0), (3, 0)).len(), 1);
    }
}
