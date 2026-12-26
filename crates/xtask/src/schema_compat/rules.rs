// SPDX-License-Identifier: Apache-2.0

//! Schema compatibility rules and verdict evaluation.
//!
//! Adding a new rule requires implementing one check function and registering it in [`RULES`].

use super::model::{Node, NormalizedSchema};
use std::collections::BTreeSet;
use weaver_semconv::forward_compat::{variant_policy_kinds, VariantPolicyKind};

/// Whether a schema is an input schema (definition / definition manifest) or an output schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaKind {
    Input,
    Output,
}

/// Which schemas a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleScope {
    All,
    InputOnly,
}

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
            Severity::Policy => "add a policy in VARIANT_POLICIES or revert change",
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
    Node(fn(&str, &Node, &Node) -> Vec<Finding>),
}

/// Registered compatibility rule.
pub struct Rule {
    pub id: &'static str,
    pub scope: RuleScope,
    pub check: RuleCheck,
}

/// All registered schema compatibility rules.
pub const RULES: &[Rule] = &[
    Rule {
        id: "PROPERTY_NO_DELETE",
        scope: RuleScope::All,
        check: RuleCheck::Schema(property_no_delete),
    },
    Rule {
        id: "PROPERTY_ADDED",
        scope: RuleScope::All,
        check: RuleCheck::Schema(property_added),
    },
    Rule {
        id: "TYPE_NO_DELETE",
        scope: RuleScope::All,
        check: RuleCheck::Node(type_no_delete),
    },
    Rule {
        id: "TYPE_ADDED",
        scope: RuleScope::All,
        check: RuleCheck::Node(type_added),
    },
    Rule {
        id: "PROPERTY_REQUIRED_NO_ADD",
        scope: RuleScope::All,
        check: RuleCheck::Node(property_required_no_add),
    },
    Rule {
        id: "PROPERTY_OPTIONAL_ADDED",
        scope: RuleScope::All,
        check: RuleCheck::Schema(property_optional_added),
    },
    Rule {
        id: "VARIANT_NO_DELETE",
        scope: RuleScope::All,
        check: RuleCheck::Node(variant_no_delete),
    },
    Rule {
        id: "VARIANT_ADDED",
        scope: RuleScope::All,
        check: RuleCheck::Node(variant_added),
    },
    Rule {
        id: "CLOSED_ENUM_NO_ADD",
        scope: RuleScope::InputOnly,
        check: RuleCheck::Schema(closed_enum_no_add),
    },
    Rule {
        id: "VARIANT_POLICY_REQUIRED",
        scope: RuleScope::InputOnly,
        check: RuleCheck::Schema(variant_policy_required),
    },
    Rule {
        id: "CONST_NO_CHANGE",
        scope: RuleScope::All,
        check: RuleCheck::Node(const_no_change),
    },
    Rule {
        id: "CONSTRAINT_NO_TIGHTEN",
        scope: RuleScope::All,
        check: RuleCheck::Node(constraint_no_tighten),
    },
    Rule {
        id: "CONSTRAINT_RELAXED",
        scope: RuleScope::All,
        check: RuleCheck::Node(constraint_relaxed),
    },
    Rule {
        id: "OBJECT_NO_CLOSE",
        scope: RuleScope::All,
        check: RuleCheck::Node(object_no_close),
    },
    Rule {
        id: "OBJECT_OPENED",
        scope: RuleScope::All,
        check: RuleCheck::Node(object_opened),
    },
    Rule {
        id: "DEFAULT_NO_CHANGE",
        scope: RuleScope::All,
        check: RuleCheck::Schema(default_no_change),
    },
];

/// Explicit exception for a compatibility finding (for example, a bug-fix tightening).
pub struct AllowlistEntry {
    pub schema: &'static str,
    pub rule_id: &'static str,
    pub path: &'static str,
    pub reason: &'static str,
}

/// Reviewed exceptions to compatibility findings. Remove entries once the next release tag includes them.
pub const ALLOWLIST: &[AllowlistEntry] = &[];

/// Removes findings matched by `allowlist`, returning `(remaining, matched_entries)`.
pub fn apply_allowlist<'a>(
    schema_name: &str,
    findings: Vec<Finding>,
    allowlist: &'a [AllowlistEntry],
) -> (Vec<Finding>, Vec<&'a AllowlistEntry>) {
    let mut remaining = Vec::with_capacity(findings.len());
    let mut matched = vec![];
    for finding in findings {
        if let Some(entry) = allowlist.iter().find(|e| {
            e.schema == schema_name && e.rule_id == finding.rule_id && e.path == finding.path
        }) {
            matched.push(entry);
        } else {
            remaining.push(finding);
        }
    }
    (remaining, matched)
}

/// Runs all rules applicable to `kind` against `old` and `new`.
pub fn run_rules(old: &NormalizedSchema, new: &NormalizedSchema, kind: SchemaKind) -> Vec<Finding> {
    let mut findings = vec![];
    for rule in RULES {
        if rule.scope == RuleScope::InputOnly && kind != SchemaKind::Input {
            continue;
        }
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

fn child_path(parent: &str, field: &str) -> String {
    if parent.is_empty() {
        field.to_owned()
    } else {
        format!("{parent}.{field}")
    }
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

fn type_no_delete(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    // Unconstrained `{}` restricted to specific types is breaking.
    if old.types.is_empty() && !new.types.is_empty() {
        let allowed: Vec<&str> = new.types.iter().map(String::as_str).collect();
        return vec![Finding::new(
            Severity::Breaking,
            path,
            format!("unconstrained type restricted to [{}]", allowed.join(", ")),
        )];
    }
    if new.types.is_empty() {
        return vec![];
    }
    old.types
        .difference(&new.types)
        // In JSON Schema `number` is a superset of `integer`.
        .filter(|ty| !(*ty == "integer" && new.types.contains("number")))
        .map(|ty| Finding::new(Severity::Breaking, path, format!("type '{ty}' removed")))
        .collect()
}

fn type_added(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    if !old.types.is_empty() && new.types.is_empty() {
        return vec![Finding::new(
            Severity::Addition,
            path,
            "type widened to any",
        )];
    }
    if old.types.is_empty() {
        return vec![];
    }
    new.types
        .difference(&old.types)
        .map(|ty| Finding::new(Severity::Addition, path, format!("type '{ty}' added")))
        .collect()
}

fn property_required_no_add(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    new.required
        .difference(&old.required)
        .map(|field| {
            Finding::new(
                Severity::Breaking,
                child_path(path, field),
                "property became required",
            )
        })
        .collect()
}

fn property_optional_added(old: &NormalizedSchema, new: &NormalizedSchema) -> Vec<Finding> {
    let mut findings = vec![];
    for (path, old_node) in &old.nodes {
        let Some(new_node) = new.nodes.get(path) else {
            continue;
        };
        for field in old_node.required.difference(&new_node.required) {
            let full = child_path(path, field);
            // Skip deleted properties; PROPERTY_NO_DELETE already flags them as Breaking.
            if new.nodes.contains_key(&full) {
                findings.push(Finding::new(
                    Severity::Addition,
                    full,
                    "property became optional",
                ));
            }
        }
    }
    findings
}

fn is_pure_enum(node: &Node) -> bool {
    !node.enum_values.is_empty()
        && node
            .union_variants
            .iter()
            .all(|v| node.enum_values.contains(v))
}

fn variant_no_delete(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    // `file_format` is the version header itself, validated via version resolution.
    if path == "file_format" {
        return vec![];
    }
    let mut findings = vec![];
    // Restricting an unrestricted field to enum/const values is breaking.
    if old.enum_values.is_empty() && is_pure_enum(new) {
        findings.push(Finding::new(
            Severity::Breaking,
            path,
            "unrestricted field restricted to enum values",
        ));
    } else if !old.enum_values.is_empty() && !new.enum_values.is_empty() {
        for v in old.enum_values.difference(&new.enum_values) {
            findings.push(Finding::new(
                Severity::Breaking,
                path,
                format!("variant '{v}' removed"),
            ));
        }
    }
    if !old.union_variants.is_empty() && !new.union_variants.is_empty() {
        for v in old.union_variants.difference(&new.union_variants) {
            // Avoid duplicating a finding already emitted via `enum_values`.
            if !old.enum_values.contains(v) {
                findings.push(Finding::new(
                    Severity::Breaking,
                    path,
                    format!("variant '{v}' removed"),
                ));
            }
        }
    }
    findings
}

fn variant_added(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    let mut findings = vec![];
    if is_pure_enum(old) && new.enum_values.is_empty() {
        findings.push(Finding::new(
            Severity::Addition,
            path,
            "enum widened to unrestricted values",
        ));
    } else if !old.enum_values.is_empty() && !new.enum_values.is_empty() {
        for v in new.enum_values.difference(&old.enum_values) {
            findings.push(Finding::new(
                Severity::Addition,
                path,
                format!("variant '{v}' added"),
            ));
        }
    }
    if !old.union_variants.is_empty() && !new.union_variants.is_empty() {
        for v in new.union_variants.difference(&old.union_variants) {
            if !new.enum_values.contains(v) {
                findings.push(Finding::new(
                    Severity::Addition,
                    path,
                    format!("variant '{v}' added"),
                ));
            }
        }
    } else if old.union_variants.is_empty() && !new.union_variants.is_empty() {
        // Widening a single type/$ref into a union that includes it is an addition.
        for v in &new.union_variants {
            if !old.def_names.contains(v) && !old.types.contains(v) {
                findings.push(Finding::new(
                    Severity::Addition,
                    path,
                    format!("variant '{v}' added"),
                ));
            }
        }
    }
    findings
}

fn closed_enum_no_add(old: &NormalizedSchema, new: &NormalizedSchema) -> Vec<Finding> {
    let mut findings = vec![];
    for (location, kind) in variant_policy_kinds() {
        if kind != VariantPolicyKind::Closed {
            continue;
        }
        let (Some(old_variants), Some(new_variants)) = (
            old.variant_defs.get(location),
            new.variant_defs.get(location),
        ) else {
            continue;
        };
        for added in new_variants.difference(old_variants) {
            // Closed enums cannot gain variants within a major version (requires major bump or open fallback).
            findings.push(Finding::new(
                Severity::Breaking,
                format!("$defs/{location}"),
                format!("variant '{added}' added to closed enum"),
            ));
        }
    }
    findings
}

fn variant_policy_required(_old: &NormalizedSchema, new: &NormalizedSchema) -> Vec<Finding> {
    let mut findings = vec![];
    for inline in &new.root_inline_variants {
        findings.push(Finding::new(
            Severity::Policy,
            format!("properties/{inline}"),
            "inline variant type at schema root has no policy; move into $defs and add to VARIANT_POLICIES",
        ));
    }
    let listed: BTreeSet<&str> = variant_policy_kinds().map(|(loc, _)| loc).collect();
    for location in new.variant_defs.keys() {
        let covered = listed
            .iter()
            .any(|l| location == l || location.starts_with(&format!("{l}/")));
        if !covered {
            findings.push(Finding::new(
                Severity::Policy,
                format!("$defs/{location}"),
                "variant type has no forward-compatibility policy in VARIANT_POLICIES",
            ));
        }
    }
    findings
}

fn const_no_change(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    match (&old.const_value, &new.const_value) {
        (Some(a), Some(b)) if a != b => vec![Finding::new(
            Severity::Breaking,
            path,
            format!("const changed from {a} to {b}"),
        )],
        _ => vec![],
    }
}

fn constraint_no_tighten(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    let mut findings = vec![];
    let oc = &old.constraints;
    let nc = &new.constraints;

    // Lower bounds tighten when added or increased.
    for (name, old_v, new_v) in [
        ("minLength", oc.min_length, nc.min_length),
        ("minItems", oc.min_items, nc.min_items),
    ] {
        match (old_v, new_v) {
            (None, Some(n)) => findings.push(Finding::new(
                Severity::Breaking,
                path,
                format!("{name} added ({n})"),
            )),
            (Some(o), Some(n)) if n > o => findings.push(Finding::new(
                Severity::Breaking,
                path,
                format!("{name} increased from {o} to {n}"),
            )),
            _ => {}
        }
    }
    // Upper bounds tighten when added or decreased.
    for (name, old_v, new_v) in [
        ("maxLength", oc.max_length, nc.max_length),
        ("maxItems", oc.max_items, nc.max_items),
    ] {
        match (old_v, new_v) {
            (None, Some(n)) => findings.push(Finding::new(
                Severity::Breaking,
                path,
                format!("{name} added ({n})"),
            )),
            (Some(o), Some(n)) if n < o => findings.push(Finding::new(
                Severity::Breaking,
                path,
                format!("{name} decreased from {o} to {n}"),
            )),
            _ => {}
        }
    }
    match (oc.minimum, nc.minimum) {
        (None, Some(n)) => findings.push(Finding::new(
            Severity::Breaking,
            path,
            format!("minimum added ({n})"),
        )),
        (Some(o), Some(n)) if n > o => findings.push(Finding::new(
            Severity::Breaking,
            path,
            format!("minimum increased from {o} to {n}"),
        )),
        _ => {}
    }
    match (oc.maximum, nc.maximum) {
        (None, Some(n)) => findings.push(Finding::new(
            Severity::Breaking,
            path,
            format!("maximum added ({n})"),
        )),
        (Some(o), Some(n)) if n < o => findings.push(Finding::new(
            Severity::Breaking,
            path,
            format!("maximum decreased from {o} to {n}"),
        )),
        _ => {}
    }
    match (&oc.pattern, &nc.pattern) {
        (None, Some(p)) => findings.push(Finding::new(
            Severity::Breaking,
            path,
            format!("pattern added ('{p}')"),
        )),
        (Some(o), Some(n)) if o != n => findings.push(Finding::new(
            Severity::Breaking,
            path,
            format!("pattern changed from '{o}' to '{n}' (allowlist if strictly relaxed)"),
        )),
        _ => {}
    }
    findings
}

fn constraint_relaxed(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    let mut findings = vec![];
    let oc = &old.constraints;
    let nc = &new.constraints;

    for (name, old_v, new_v) in [
        ("minLength", oc.min_length, nc.min_length),
        ("minItems", oc.min_items, nc.min_items),
    ] {
        match (old_v, new_v) {
            (Some(o), None) => findings.push(Finding::new(
                Severity::Addition,
                path,
                format!("{name} removed (was {o})"),
            )),
            (Some(o), Some(n)) if n < o => findings.push(Finding::new(
                Severity::Addition,
                path,
                format!("{name} relaxed from {o} to {n}"),
            )),
            _ => {}
        }
    }
    for (name, old_v, new_v) in [
        ("maxLength", oc.max_length, nc.max_length),
        ("maxItems", oc.max_items, nc.max_items),
    ] {
        match (old_v, new_v) {
            (Some(o), None) => findings.push(Finding::new(
                Severity::Addition,
                path,
                format!("{name} removed (was {o})"),
            )),
            (Some(o), Some(n)) if n > o => findings.push(Finding::new(
                Severity::Addition,
                path,
                format!("{name} relaxed from {o} to {n}"),
            )),
            _ => {}
        }
    }
    match (oc.minimum, nc.minimum) {
        (Some(o), None) => findings.push(Finding::new(
            Severity::Addition,
            path,
            format!("minimum removed (was {o})"),
        )),
        (Some(o), Some(n)) if n < o => findings.push(Finding::new(
            Severity::Addition,
            path,
            format!("minimum relaxed from {o} to {n}"),
        )),
        _ => {}
    }
    match (oc.maximum, nc.maximum) {
        (Some(o), None) => findings.push(Finding::new(
            Severity::Addition,
            path,
            format!("maximum removed (was {o})"),
        )),
        (Some(o), Some(n)) if n > o => findings.push(Finding::new(
            Severity::Addition,
            path,
            format!("maximum relaxed from {o} to {n}"),
        )),
        _ => {}
    }
    match (&oc.pattern, &nc.pattern) {
        (Some(o), None) => findings.push(Finding::new(
            Severity::Addition,
            path,
            format!("pattern removed (was '{o}')"),
        )),
        (Some(o), Some(n)) if o != n => findings.push(Finding::new(
            Severity::Addition,
            path,
            format!("pattern changed from '{o}' to '{n}'"),
        )),
        _ => {}
    }
    findings
}

fn object_no_close(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    if old.closed == Some(false) && new.closed == Some(true) {
        vec![Finding::new(
            Severity::Breaking,
            path,
            "object closed (additionalProperties became false)",
        )]
    } else {
        vec![]
    }
}

fn object_opened(path: &str, old: &Node, new: &Node) -> Vec<Finding> {
    if old.closed == Some(true) && new.closed == Some(false) {
        vec![Finding::new(
            Severity::Addition,
            path,
            "object opened (additionalProperties no longer false)",
        )]
    } else {
        vec![]
    }
}

fn parent_and_field(path: &str) -> Option<(&str, &str)> {
    if path.is_empty() || path.ends_with("[]") || path.ends_with(".*") {
        return None;
    }
    match path.rsplit_once('.') {
        Some((parent, field)) => Some((parent, field)),
        None => Some(("", path)),
    }
}

fn format_opt_json(v: &Option<serde_json::Value>) -> String {
    match v {
        Some(val) => val.to_string(),
        None => "none".to_owned(),
    }
}

fn default_no_change(old: &NormalizedSchema, new: &NormalizedSchema) -> Vec<Finding> {
    let mut findings = vec![];
    for (path, old_node) in &old.nodes {
        let Some(new_node) = new.nodes.get(path) else {
            continue;
        };
        if old_node.default == new_node.default {
            continue;
        }
        // A required property becoming optional with a default is backward-compatible:
        // existing valid files already specify the property.
        if old_node.default.is_none() && new_node.default.is_some() {
            if let Some((parent, field)) = parent_and_field(path) {
                let was_required = old
                    .nodes
                    .get(parent)
                    .is_some_and(|p| p.required.contains(field));
                let still_required = new
                    .nodes
                    .get(parent)
                    .is_some_and(|p| p.required.contains(field));
                if was_required && !still_required {
                    continue;
                }
            }
        }
        findings.push(Finding::new(
            Severity::Breaking,
            path,
            format!(
                "default changed from {} to {}",
                format_opt_json(&old_node.default),
                format_opt_json(&new_node.default)
            ),
        ));
    }
    findings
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
        let findings = run_rules(&old, &new, SchemaKind::Output);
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
        let findings = run_rules(&old, &new, SchemaKind::Output);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "PROPERTY_ADDED");
        assert_eq!(findings[0].severity, Severity::Addition);
        assert_eq!(findings[0].path, "b");

        assert_eq!(failing_findings(findings.clone(), (2, 0), (2, 0)).len(), 1);
        assert!(failing_findings(findings, (2, 0), (2, 1)).is_empty());
    }

    #[test]
    fn test_type_removed_and_added() {
        let old = normalize(&json!({
            "properties": { "x": { "type": ["string", "integer"] } }
        }));
        let new = normalize(&json!({
            "properties": { "x": { "type": ["string", "boolean"] } }
        }));
        let findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(findings.iter().any(|f| f.rule_id == "TYPE_NO_DELETE"
            && f.severity == Severity::Breaking
            && f.path == "x"));
        assert!(findings.iter().any(|f| f.rule_id == "TYPE_ADDED"
            && f.severity == Severity::Addition
            && f.path == "x"));
    }

    #[test]
    fn test_property_required_and_optional() {
        let old = normalize(&json!({
            "type": "object",
            "required": ["a"],
            "properties": {
                "a": { "type": "string" },
                "b": { "type": "string" }
            }
        }));
        let new = normalize(&json!({
            "type": "object",
            "required": ["b"],
            "properties": {
                "a": { "type": "string" },
                "b": { "type": "string" }
            }
        }));
        let findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(findings.iter().any(|f| {
            f.rule_id == "PROPERTY_REQUIRED_NO_ADD"
                && f.severity == Severity::Breaking
                && f.path == "b"
        }));
        assert!(findings.iter().any(|f| {
            f.rule_id == "PROPERTY_OPTIONAL_ADDED"
                && f.severity == Severity::Addition
                && f.path == "a"
        }));
    }

    #[test]
    fn test_deleted_required_property_is_not_flagged_optional() {
        let old = normalize(&json!({
            "type": "object",
            "required": ["a"],
            "properties": { "a": { "type": "string" } }
        }));
        let new = normalize(&json!({
            "type": "object",
            "properties": {}
        }));
        let findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(findings.iter().any(|f| f.rule_id == "PROPERTY_NO_DELETE"));
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "PROPERTY_OPTIONAL_ADDED"));
    }

    #[test]
    fn test_variant_removed_and_added() {
        let old = normalize(&json!({
            "properties": {
                "status": { "oneOf": [{ "const": "alpha" }, { "const": "beta" }] }
            }
        }));
        let new = normalize(&json!({
            "properties": {
                "status": { "oneOf": [{ "const": "alpha" }, { "const": "gamma" }] }
            }
        }));
        let findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(findings.iter().any(|f| {
            f.rule_id == "VARIANT_NO_DELETE"
                && f.severity == Severity::Breaking
                && f.path == "status"
                && f.detail.contains("beta")
        }));
        assert!(findings.iter().any(|f| {
            f.rule_id == "VARIANT_ADDED"
                && f.severity == Severity::Addition
                && f.path == "status"
                && f.detail.contains("gamma")
        }));
    }

    #[test]
    fn test_closed_enum_no_add_input_only() {
        let old = normalize(&json!({
            "$defs": {
                "InstrumentSpec": {
                    "oneOf": [{ "const": "counter" }, { "const": "gauge" }]
                }
            },
            "properties": { "instrument": { "$ref": "#/$defs/InstrumentSpec" } }
        }));
        let new = normalize(&json!({
            "$defs": {
                "InstrumentSpec": {
                    "oneOf": [{ "const": "counter" }, { "const": "gauge" }, { "const": "summary" }]
                }
            },
            "properties": { "instrument": { "$ref": "#/$defs/InstrumentSpec" } }
        }));
        let input_findings = run_rules(&old, &new, SchemaKind::Input);
        let closed: Vec<Finding> = input_findings
            .into_iter()
            .filter(|f| f.rule_id == "CLOSED_ENUM_NO_ADD")
            .collect();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].severity, Severity::Breaking);
        assert_eq!(closed[0].path, "$defs/InstrumentSpec");
        assert!(closed[0].detail.contains("summary"));
        // Fails on minor bump, allowed on major bump.
        assert_eq!(failing_findings(closed.clone(), (2, 0), (2, 1)).len(), 1);
        assert!(failing_findings(closed, (2, 0), (3, 0)).is_empty());

        let output_findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(!output_findings
            .iter()
            .any(|f| f.rule_id == "CLOSED_ENUM_NO_ADD"));
    }

    #[test]
    fn test_untyped_to_typed_and_integer_to_number() {
        let any = normalize(&json!({ "properties": { "x": {} } }));
        let typed = normalize(&json!({ "properties": { "x": { "type": "string" } } }));
        assert!(run_rules(&any, &typed, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "TYPE_NO_DELETE" && f.severity == Severity::Breaking));
        assert!(run_rules(&typed, &any, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "TYPE_ADDED" && f.severity == Severity::Addition));

        let int_s = normalize(&json!({ "properties": { "n": { "type": "integer" } } }));
        let num_s = normalize(&json!({ "properties": { "n": { "type": "number" } } }));
        let findings = run_rules(&int_s, &num_s, SchemaKind::Output);
        assert!(!findings.iter().any(|f| f.rule_id == "TYPE_NO_DELETE"));
        assert!(findings.iter().any(|f| f.rule_id == "TYPE_ADDED"));
    }

    #[test]
    fn test_enum_restrict_widen_and_tagged_object_variants() {
        let free = normalize(&json!({ "properties": { "s": { "type": "string" } } }));
        let restricted =
            normalize(&json!({ "properties": { "s": { "type": "string", "enum": ["a", "b"] } } }));
        assert!(run_rules(&free, &restricted, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "VARIANT_NO_DELETE" && f.severity == Severity::Breaking));
        assert!(run_rules(&restricted, &free, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "VARIANT_ADDED" && f.severity == Severity::Addition));

        let old_tagged = normalize(&json!({
            "properties": {
                "dep": {
                    "oneOf": [
                        { "type": "object", "properties": { "reason": { "const": "renamed" } } },
                        { "type": "object", "properties": { "reason": { "const": "obsoleted" } } }
                    ]
                }
            }
        }));
        let new_tagged = normalize(&json!({
            "properties": {
                "dep": {
                    "oneOf": [
                        { "type": "object", "properties": { "reason": { "const": "renamed" } } },
                        { "type": "object", "properties": { "reason": { "const": "split" } } }
                    ]
                }
            }
        }));
        let findings = run_rules(&old_tagged, &new_tagged, SchemaKind::Output);
        assert!(findings.iter().any(|f| {
            f.rule_id == "VARIANT_NO_DELETE" && f.detail.contains("reason=obsoleted")
        }));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "VARIANT_ADDED" && f.detail.contains("reason=split")));

        // Widening an object to also accept a string const shorthand is additive, not breaking.
        let obj_only = normalize(&json!({ "properties": { "x": { "type": "object" } } }));
        let obj_or_const = normalize(&json!({
            "properties": {
                "x": { "oneOf": [{ "type": "object" }, { "const": "none" }] }
            }
        }));
        let widened = run_rules(&obj_only, &obj_or_const, SchemaKind::Output);
        assert!(!widened.iter().any(|f| f.severity == Severity::Breaking));
        assert!(widened
            .iter()
            .any(|f| f.rule_id == "VARIANT_ADDED" && f.detail.contains("none")));

        // Typeless enum widened to string must not trigger TYPE_NO_DELETE.
        let typeless_enum = normalize(&json!({ "properties": { "e": { "enum": ["a", "b"] } } }));
        let string_s = normalize(&json!({ "properties": { "e": { "type": "string" } } }));
        let widen_enum = run_rules(&typeless_enum, &string_s, SchemaKind::Output);
        assert!(!widen_enum.iter().any(|f| f.severity == Severity::Breaking));
        assert!(widen_enum.iter().any(|f| f.rule_id == "VARIANT_ADDED"));
    }

    #[test]
    fn test_file_format_excluded_from_variant_rules() {
        let old = normalize(&json!({
            "properties": { "file_format": { "type": "string", "const": "definition/2" } }
        }));
        let new = normalize(&json!({
            "properties": { "file_format": { "type": "string", "pattern": "^definition/2(\\.\\d+)?$" } }
        }));
        let findings = run_rules(&old, &new, SchemaKind::Input);
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "VARIANT_NO_DELETE" || f.rule_id == "VARIANT_ADDED"));
    }

    #[test]
    fn test_variant_policy_required_covered_and_root_inline() {
        let empty = normalize(&json!({ "$defs": {}, "properties": {} }));
        let covered = normalize(&json!({
            "$defs": {
                "Stability": { "oneOf": [{ "const": "development" }, { "const": "stable" }] }
            },
            "properties": { "stability": { "$ref": "#/$defs/Stability" } }
        }));
        assert!(!run_rules(&empty, &covered, SchemaKind::Input)
            .iter()
            .any(|f| f.rule_id == "VARIANT_POLICY_REQUIRED"));

        let root_inline = normalize(&json!({
            "properties": { "bad": { "enum": ["a", "b"] } }
        }));
        assert!(run_rules(&empty, &root_inline, SchemaKind::Input)
            .iter()
            .any(|f| f.rule_id == "VARIANT_POLICY_REQUIRED" && f.path == "properties/bad"));
    }

    #[test]
    fn test_variant_policy_required_input_only() {
        let old = normalize(&json!({ "$defs": {}, "properties": {} }));
        let new = normalize(&json!({
            "$defs": {
                "UnlistedEnum": { "oneOf": [{ "const": "a" }, { "const": "b" }] }
            },
            "properties": { "e": { "$ref": "#/$defs/UnlistedEnum" } }
        }));
        let input_findings = run_rules(&old, &new, SchemaKind::Input);
        assert!(input_findings.iter().any(|f| {
            f.rule_id == "VARIANT_POLICY_REQUIRED"
                && f.severity == Severity::Policy
                && f.path == "$defs/UnlistedEnum"
        }));
        let output_findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(!output_findings
            .iter()
            .any(|f| f.rule_id == "VARIANT_POLICY_REQUIRED"));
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

    #[test]
    fn test_const_no_change() {
        let old = normalize(&json!({ "properties": { "tag": { "const": "a" } } }));
        let new = normalize(&json!({ "properties": { "tag": { "const": "b" } } }));
        let findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "CONST_NO_CHANGE" && f.severity == Severity::Breaking));
    }

    #[test]
    fn test_constraints_tightened_and_relaxed() {
        let old = normalize(&json!({
            "properties": {
                "s": { "type": "string", "minLength": 2, "maxLength": 10, "pattern": "^[a-z]+$" },
                "n": { "type": "number", "minimum": 0.0, "maximum": 10.0 },
                "arr": { "type": "array", "minItems": 1, "maxItems": 5 }
            }
        }));
        let tighter = normalize(&json!({
            "properties": {
                "s": { "type": "string", "minLength": 3, "maxLength": 8, "pattern": "^[a-f]+$" },
                "n": { "type": "number", "minimum": 1.0, "maximum": 5.0 },
                "arr": { "type": "array", "minItems": 2, "maxItems": 4 }
            }
        }));
        let tight_findings = run_rules(&old, &tighter, SchemaKind::Output);
        assert_eq!(
            tight_findings
                .iter()
                .filter(|f| f.rule_id == "CONSTRAINT_NO_TIGHTEN" && f.severity == Severity::Breaking)
                .count(),
            7
        );

        let looser = normalize(&json!({
            "properties": {
                "s": { "type": "string", "minLength": 1, "maxLength": 20 },
                "n": { "type": "number", "minimum": -1.0, "maximum": 20.0 },
                "arr": { "type": "array", "minItems": 0, "maxItems": 10 }
            }
        }));
        let loose_findings = run_rules(&old, &looser, SchemaKind::Output);
        assert_eq!(
            loose_findings
                .iter()
                .filter(|f| f.rule_id == "CONSTRAINT_RELAXED" && f.severity == Severity::Addition)
                .count(),
            7
        );
    }

    #[test]
    fn test_object_closed_and_opened() {
        let open = normalize(&json!({ "properties": { "m": { "type": "object" } } }));
        let closed = normalize(&json!({
            "properties": { "m": { "type": "object", "additionalProperties": false } }
        }));
        assert!(run_rules(&open, &closed, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "OBJECT_NO_CLOSE" && f.severity == Severity::Breaking));
        assert!(run_rules(&closed, &open, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "OBJECT_OPENED" && f.severity == Severity::Addition));
    }

    #[test]
    fn test_default_no_change() {
        let old = normalize(&json!({
            "properties": { "stability": { "type": "string", "default": "development" } }
        }));
        let new = normalize(&json!({
            "properties": { "stability": { "type": "string", "default": "stable" } }
        }));
        assert!(run_rules(&old, &new, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "DEFAULT_NO_CHANGE" && f.severity == Severity::Breaking));

        // Required property becoming optional with a default is additive, not breaking.
        let req_old = normalize(&json!({
            "type": "object",
            "required": ["stability"],
            "properties": { "stability": { "type": "string" } }
        }));
        let opt_with_default = normalize(&json!({
            "type": "object",
            "properties": { "stability": { "type": "string", "default": "development" } }
        }));
        let findings = run_rules(&req_old, &opt_with_default, SchemaKind::Output);
        assert!(!findings.iter().any(|f| f.rule_id == "DEFAULT_NO_CHANGE"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "PROPERTY_OPTIONAL_ADDED"));
    }

    #[test]
    fn test_allowlist_filters_matching_finding() {
        let findings = vec![
            Finding {
                rule_id: "CONSTRAINT_NO_TIGHTEN",
                severity: Severity::Breaking,
                path: "id".to_owned(),
                detail: "pattern changed".to_owned(),
            },
            Finding {
                rule_id: "PROPERTY_NO_DELETE",
                severity: Severity::Breaking,
                path: "other".to_owned(),
                detail: "property removed".to_owned(),
            },
        ];
        let allowlist = [AllowlistEntry {
            schema: "SemconvDefinitionV2",
            rule_id: "CONSTRAINT_NO_TIGHTEN",
            path: "id",
            reason: "pattern strictly relaxed",
        }];
        let (remaining, matched) = apply_allowlist("SemconvDefinitionV2", findings, &allowlist);
        assert_eq!(matched.len(), 1);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].path, "other");
    }
}
