// SPDX-License-Identifier: Apache-2.0

//! Schema compatibility rules and verdict evaluation aligned with `schemas/stability_policy.md`.
//!
//! Adding a new rule requires implementing one check function and registering it in [`RULES`].

use super::model::{Node, NormalizedSchema};
use std::collections::BTreeSet;
use weaver_semconv::forward_compat::{variant_policy_kinds, VariantPolicyKind};

/// Whether a schema is an input schema (definition / definition manifest) or an output schema
/// (resolved registry / publication manifest / materialized registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaKind {
    Input,
    Output,
}

/// Classification of a schema change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Backward-incompatible within a major version; requires a major bump.
    Breaking,
    /// Backward-compatible addition; requires a minor bump.
    Addition,
    /// Policy invariant violation; fails regardless of version bump.
    Policy,
}

impl Severity {
    /// Short fix hint shown in failure diagnostics.
    pub fn fix_hint(self) -> &'static str {
        match self {
            Severity::Breaking => "bump major version",
            Severity::Addition => "bump minor version",
            Severity::Policy => "align schema policy or revert change",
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
    Schema(fn(&NormalizedSchema, &NormalizedSchema, SchemaKind) -> Vec<Finding>),
    /// Runs for every path present in both baseline and current schemas.
    Node(fn(&str, &Node, &Node, SchemaKind) -> Vec<Finding>),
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
    Rule {
        id: "TYPE_NO_DELETE",
        check: RuleCheck::Node(type_no_delete),
    },
    Rule {
        id: "TYPE_ADDED",
        check: RuleCheck::Node(type_added),
    },
    Rule {
        id: "PROPERTY_REQUIRED_CHANGED",
        check: RuleCheck::Node(property_required_added),
    },
    Rule {
        id: "PROPERTY_OPTIONAL_CHANGED",
        check: RuleCheck::Schema(property_required_removed),
    },
    Rule {
        id: "VARIANT_NO_DELETE",
        check: RuleCheck::Node(variant_no_delete),
    },
    Rule {
        id: "VARIANT_ADDED",
        check: RuleCheck::Node(variant_added),
    },
    Rule {
        id: "CLOSED_ENUM_NO_ADD",
        check: RuleCheck::Schema(closed_enum_no_add),
    },
    Rule {
        id: "VARIANT_POLICY_REQUIRED",
        check: RuleCheck::Schema(variant_policy_required),
    },
    Rule {
        id: "CONST_NO_CHANGE",
        check: RuleCheck::Node(const_no_change),
    },
    Rule {
        id: "CONSTRAINT_TIGHTENED",
        check: RuleCheck::Node(constraint_tightened),
    },
    Rule {
        id: "CONSTRAINT_RELAXED",
        check: RuleCheck::Node(constraint_relaxed),
    },
    Rule {
        id: "OBJECT_CLOSED",
        check: RuleCheck::Node(object_closed),
    },
    Rule {
        id: "OBJECT_OPENED",
        check: RuleCheck::Node(object_opened),
    },
    Rule {
        id: "DEFAULT_NO_CHANGE",
        check: RuleCheck::Schema(default_no_change),
    },
];

/// Explicit exception for a compatibility finding (for example, a bug-fix bar exception or
/// strictly relaxed regex pattern).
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

/// Runs all registered rules against `old` and `new` for `kind`.
pub fn run_rules(old: &NormalizedSchema, new: &NormalizedSchema, kind: SchemaKind) -> Vec<Finding> {
    let mut findings = vec![];
    for rule in RULES {
        let mut rule_findings = match rule.check {
            RuleCheck::Schema(check) => check(old, new, kind),
            RuleCheck::Node(check) => {
                let mut out = vec![];
                for (path, old_node) in &old.nodes {
                    if let Some(new_node) = new.nodes.get(path) {
                        out.extend(check(path, old_node, new_node, kind));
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

/// Severity when tightening what is accepted/written: Breaking on inputs, Addition on outputs.
fn tighten_severity(kind: SchemaKind) -> Severity {
    match kind {
        SchemaKind::Input => Severity::Breaking,
        SchemaKind::Output => Severity::Addition,
    }
}

/// Severity when relaxing what is accepted/written: Addition on inputs, Breaking on outputs.
fn relax_severity(kind: SchemaKind) -> Severity {
    match kind {
        SchemaKind::Input => Severity::Addition,
        SchemaKind::Output => Severity::Breaking,
    }
}

fn child_path(parent: &str, field: &str) -> String {
    if parent.is_empty() {
        field.to_owned()
    } else {
        format!("{parent}.{field}")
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

fn is_pure_enum(node: &Node) -> bool {
    !node.enum_values.is_empty()
        && node
            .union_variants
            .iter()
            .all(|v| node.enum_values.contains(v))
}

fn property_no_delete(
    old: &NormalizedSchema,
    new: &NormalizedSchema,
    _kind: SchemaKind,
) -> Vec<Finding> {
    let old_paths = old.property_paths();
    let new_paths = new.property_paths();
    old_paths
        .difference(&new_paths)
        .map(|path| Finding::new(Severity::Breaking, path, "property removed"))
        .collect()
}

fn property_added(
    old: &NormalizedSchema,
    new: &NormalizedSchema,
    _kind: SchemaKind,
) -> Vec<Finding> {
    let old_paths = old.property_paths();
    let new_paths = new.property_paths();
    new_paths
        .difference(&old_paths)
        .map(|path| Finding::new(Severity::Addition, path, "property added"))
        .collect()
}

fn type_no_delete(path: &str, old: &Node, new: &Node, kind: SchemaKind) -> Vec<Finding> {
    let sev = tighten_severity(kind);
    if old.types.is_empty() && !new.types.is_empty() {
        let allowed: Vec<&str> = new.types.iter().map(String::as_str).collect();
        return vec![Finding::new(
            sev,
            path,
            format!("unconstrained type restricted to [{}]", allowed.join(", ")),
        )];
    }
    if new.types.is_empty() {
        return vec![];
    }
    old.types
        .difference(&new.types)
        .map(|ty| Finding::new(sev, path, format!("type '{ty}' removed")))
        .collect()
}

fn type_added(path: &str, old: &Node, new: &Node, _kind: SchemaKind) -> Vec<Finding> {
    // Per stability_policy.md: changing or widening a property's type is breaking on both
    // input and output schemas (add a new property and deprecate the old one instead).
    if !old.types.is_empty() && new.types.is_empty() {
        return vec![Finding::new(
            Severity::Breaking,
            path,
            "type widened to any",
        )];
    }
    if old.types.is_empty() {
        return vec![];
    }
    new.types
        .difference(&old.types)
        .map(|ty| Finding::new(Severity::Breaking, path, format!("type '{ty}' added")))
        .collect()
}

fn property_required_added(path: &str, old: &Node, new: &Node, kind: SchemaKind) -> Vec<Finding> {
    let sev = tighten_severity(kind);
    let detail = match kind {
        SchemaKind::Input => "property became required",
        SchemaKind::Output => "optional output property is now always written",
    };
    new.required
        .difference(&old.required)
        .map(|field| Finding::new(sev, child_path(path, field), detail))
        .collect()
}

fn property_required_removed(
    old: &NormalizedSchema,
    new: &NormalizedSchema,
    kind: SchemaKind,
) -> Vec<Finding> {
    let sev = relax_severity(kind);
    let detail = match kind {
        SchemaKind::Input => "property became optional",
        SchemaKind::Output => "required output property became optional",
    };
    let mut findings = vec![];
    for (path, old_node) in &old.nodes {
        let Some(new_node) = new.nodes.get(path) else {
            continue;
        };
        for field in old_node.required.difference(&new_node.required) {
            let full = child_path(path, field);
            // Skip deleted properties; PROPERTY_NO_DELETE already flags them as Breaking.
            if new.nodes.contains_key(&full) {
                findings.push(Finding::new(sev, full, detail));
            }
        }
    }
    findings
}

fn variant_no_delete(path: &str, old: &Node, new: &Node, kind: SchemaKind) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    let sev = tighten_severity(kind);
    let mut findings = vec![];
    if old.enum_values.is_empty() && is_pure_enum(new) {
        findings.push(Finding::new(
            sev,
            path,
            "unrestricted field restricted to enum values",
        ));
    } else if !old.enum_values.is_empty() && !new.enum_values.is_empty() {
        for v in old.enum_values.difference(&new.enum_values) {
            findings.push(Finding::new(sev, path, format!("variant '{v}' removed")));
        }
    }
    if !old.union_variants.is_empty() && !new.union_variants.is_empty() {
        for v in old.union_variants.difference(&new.union_variants) {
            if !old.enum_values.contains(v) {
                findings.push(Finding::new(sev, path, format!("variant '{v}' removed")));
            }
        }
    } else if !old.union_variants.is_empty() && new.union_variants.is_empty() {
        // Multi-branch union collapsed to a single branch.
        for v in &old.union_variants {
            if !new.def_names.contains(v)
                && !new.types.contains(v)
                && !new.enum_values.contains(v)
                && !old.enum_values.contains(v)
            {
                findings.push(Finding::new(sev, path, format!("variant '{v}' removed")));
            }
        }
    }
    findings
}

fn closed_enum_no_add(
    old: &NormalizedSchema,
    new: &NormalizedSchema,
    _kind: SchemaKind,
) -> Vec<Finding> {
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
            findings.push(Finding::new(
                Severity::Breaking,
                format!("$defs/{location}"),
                format!("variant '{added}' added to closed enum"),
            ));
        }
    }
    findings
}

fn variant_policy_required(
    _old: &NormalizedSchema,
    new: &NormalizedSchema,
    kind: SchemaKind,
) -> Vec<Finding> {
    if kind != SchemaKind::Input {
        return vec![];
    }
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

fn variant_added(path: &str, old: &Node, new: &Node, kind: SchemaKind) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    let mut findings = vec![];
    if is_pure_enum(old) && new.enum_values.is_empty() {
        findings.push(Finding::new(
            relax_severity(kind),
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

fn const_no_change(path: &str, old: &Node, new: &Node, _kind: SchemaKind) -> Vec<Finding> {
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

fn constraint_tightened(path: &str, old: &Node, new: &Node, kind: SchemaKind) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    let sev = tighten_severity(kind);
    let mut findings = vec![];
    let oc = &old.constraints;
    let nc = &new.constraints;

    for (name, old_v, new_v) in [
        ("minLength", oc.min_length, nc.min_length),
        ("minItems", oc.min_items, nc.min_items),
    ] {
        match (old_v, new_v) {
            (None, Some(n)) => {
                findings.push(Finding::new(sev, path, format!("{name} added ({n})")))
            }
            (Some(o), Some(n)) if n > o => findings.push(Finding::new(
                sev,
                path,
                format!("{name} increased from {o} to {n}"),
            )),
            _ => {}
        }
    }
    for (name, old_v, new_v) in [
        ("maxLength", oc.max_length, nc.max_length),
        ("maxItems", oc.max_items, nc.max_items),
    ] {
        match (old_v, new_v) {
            (None, Some(n)) => {
                findings.push(Finding::new(sev, path, format!("{name} added ({n})")))
            }
            (Some(o), Some(n)) if n < o => findings.push(Finding::new(
                sev,
                path,
                format!("{name} decreased from {o} to {n}"),
            )),
            _ => {}
        }
    }
    match (oc.minimum, nc.minimum) {
        (None, Some(n)) => findings.push(Finding::new(sev, path, format!("minimum added ({n})"))),
        (Some(o), Some(n)) if n > o => findings.push(Finding::new(
            sev,
            path,
            format!("minimum increased from {o} to {n}"),
        )),
        _ => {}
    }
    match (oc.maximum, nc.maximum) {
        (None, Some(n)) => findings.push(Finding::new(sev, path, format!("maximum added ({n})"))),
        (Some(o), Some(n)) if n < o => findings.push(Finding::new(
            sev,
            path,
            format!("maximum decreased from {o} to {n}"),
        )),
        _ => {}
    }
    match (&oc.pattern, &nc.pattern) {
        (None, Some(p)) => findings.push(Finding::new(sev, path, format!("pattern added ('{p}')"))),
        (Some(o), Some(n)) if o != n => findings.push(Finding::new(
            sev,
            path,
            format!("pattern changed from '{o}' to '{n}' (allowlist if strictly relaxed)"),
        )),
        _ => {}
    }
    findings
}

fn constraint_relaxed(path: &str, old: &Node, new: &Node, kind: SchemaKind) -> Vec<Finding> {
    if path == "file_format" {
        return vec![];
    }
    let sev = relax_severity(kind);
    let mut findings = vec![];
    let oc = &old.constraints;
    let nc = &new.constraints;

    for (name, old_v, new_v) in [
        ("minLength", oc.min_length, nc.min_length),
        ("minItems", oc.min_items, nc.min_items),
    ] {
        match (old_v, new_v) {
            (Some(o), None) => {
                findings.push(Finding::new(sev, path, format!("{name} removed (was {o})")))
            }
            (Some(o), Some(n)) if n < o => findings.push(Finding::new(
                sev,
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
            (Some(o), None) => {
                findings.push(Finding::new(sev, path, format!("{name} removed (was {o})")))
            }
            (Some(o), Some(n)) if n > o => findings.push(Finding::new(
                sev,
                path,
                format!("{name} relaxed from {o} to {n}"),
            )),
            _ => {}
        }
    }
    match (oc.minimum, nc.minimum) {
        (Some(o), None) => findings.push(Finding::new(
            sev,
            path,
            format!("minimum removed (was {o})"),
        )),
        (Some(o), Some(n)) if n < o => findings.push(Finding::new(
            sev,
            path,
            format!("minimum relaxed from {o} to {n}"),
        )),
        _ => {}
    }
    match (oc.maximum, nc.maximum) {
        (Some(o), None) => findings.push(Finding::new(
            sev,
            path,
            format!("maximum removed (was {o})"),
        )),
        (Some(o), Some(n)) if n > o => findings.push(Finding::new(
            sev,
            path,
            format!("maximum relaxed from {o} to {n}"),
        )),
        _ => {}
    }
    match (&oc.pattern, &nc.pattern) {
        (Some(o), None) => findings.push(Finding::new(
            sev,
            path,
            format!("pattern removed (was '{o}')"),
        )),
        (Some(o), Some(n)) if o != n => findings.push(Finding::new(
            sev,
            path,
            format!("pattern changed from '{o}' to '{n}'"),
        )),
        _ => {}
    }
    findings
}

fn object_closed(path: &str, old: &Node, new: &Node, kind: SchemaKind) -> Vec<Finding> {
    if old.closed == Some(false) && new.closed == Some(true) {
        vec![Finding::new(
            tighten_severity(kind),
            path,
            "object closed (additionalProperties became false)",
        )]
    } else {
        vec![]
    }
}

fn object_opened(path: &str, old: &Node, new: &Node, _kind: SchemaKind) -> Vec<Finding> {
    // Per stability_policy.md, output readers must ignore unknown properties, so opening
    // an object is always a minor addition rather than breaking.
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

fn default_no_change(
    old: &NormalizedSchema,
    new: &NormalizedSchema,
    kind: SchemaKind,
) -> Vec<Finding> {
    let mut findings = vec![];
    for (path, old_node) in &old.nodes {
        let Some(new_node) = new.nodes.get(path) else {
            continue;
        };
        if old_node.default == new_node.default {
            continue;
        }
        // On inputs, a required property becoming optional with a default is backward-compatible:
        // existing valid files already specify the property.
        if kind == SchemaKind::Input && old_node.default.is_none() && new_node.default.is_some() {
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
    fn test_property_no_delete_and_added() {
        let old = normalize(&json!({
            "properties": { "a": { "type": "string" }, "b": { "type": "string" } }
        }));
        let new = normalize(&json!({
            "properties": { "a": { "type": "string" }, "c": { "type": "string" } }
        }));
        let findings = run_rules(&old, &new, SchemaKind::Input);
        assert!(findings.iter().any(|f| {
            f.rule_id == "PROPERTY_NO_DELETE" && f.severity == Severity::Breaking && f.path == "b"
        }));
        assert!(findings.iter().any(|f| {
            f.rule_id == "PROPERTY_ADDED" && f.severity == Severity::Addition && f.path == "c"
        }));
        assert_eq!(failing_findings(findings.clone(), (2, 0), (2, 1)).len(), 1);
        assert!(failing_findings(findings, (2, 0), (3, 0)).is_empty());
    }

    #[test]
    fn test_type_changes_input_vs_output() {
        let narrow = normalize(&json!({ "properties": { "x": { "type": "string" } } }));
        let wide = normalize(&json!({ "properties": { "x": { "type": ["string", "null"] } } }));

        // Widening is Breaking on both Input and Output (per stability_policy.md).
        assert!(run_rules(&narrow, &wide, SchemaKind::Input)
            .iter()
            .any(|f| f.rule_id == "TYPE_ADDED" && f.severity == Severity::Breaking));
        assert!(run_rules(&narrow, &wide, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "TYPE_ADDED" && f.severity == Severity::Breaking));

        // Narrowing is Breaking on Input, Addition on Output.
        assert!(run_rules(&wide, &narrow, SchemaKind::Input)
            .iter()
            .any(|f| f.rule_id == "TYPE_NO_DELETE" && f.severity == Severity::Breaking));
        assert!(run_rules(&wide, &narrow, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "TYPE_NO_DELETE" && f.severity == Severity::Addition));
    }

    #[test]
    fn test_required_optional_inverts_for_output() {
        let req = normalize(&json!({
            "type": "object",
            "required": ["a"],
            "properties": { "a": { "type": "string" } }
        }));
        let opt = normalize(&json!({
            "type": "object",
            "properties": { "a": { "type": "string" } }
        }));

        // Optional -> required: Breaking on Input, Addition on Output.
        assert!(run_rules(&opt, &req, SchemaKind::Input).iter().any(|f| {
            f.rule_id == "PROPERTY_REQUIRED_CHANGED" && f.severity == Severity::Breaking
        }));
        assert!(run_rules(&opt, &req, SchemaKind::Output).iter().any(|f| {
            f.rule_id == "PROPERTY_REQUIRED_CHANGED" && f.severity == Severity::Addition
        }));

        // Required -> optional: Addition on Input, Breaking on Output.
        assert!(run_rules(&req, &opt, SchemaKind::Input).iter().any(|f| {
            f.rule_id == "PROPERTY_OPTIONAL_CHANGED" && f.severity == Severity::Addition
        }));
        assert!(run_rules(&req, &opt, SchemaKind::Output).iter().any(|f| {
            f.rule_id == "PROPERTY_OPTIONAL_CHANGED" && f.severity == Severity::Breaking
        }));
    }

    #[test]
    fn test_variants_and_tagged_objects() {
        let old = normalize(&json!({
            "properties": {
                "dep": {
                    "oneOf": [
                        { "type": "object", "properties": { "reason": { "const": "renamed" } } },
                        { "type": "object", "properties": { "reason": { "const": "obsoleted" } } }
                    ]
                }
            }
        }));
        let new = normalize(&json!({
            "properties": {
                "dep": {
                    "oneOf": [
                        { "type": "object", "properties": { "reason": { "const": "renamed" } } },
                        { "type": "object", "properties": { "reason": { "const": "split" } } }
                    ]
                }
            }
        }));
        let input_findings = run_rules(&old, &new, SchemaKind::Input);
        assert!(input_findings.iter().any(|f| {
            f.rule_id == "VARIANT_NO_DELETE"
                && f.severity == Severity::Breaking
                && f.detail.contains("reason=obsoleted")
        }));
        assert!(input_findings.iter().any(|f| {
            f.rule_id == "VARIANT_ADDED"
                && f.severity == Severity::Addition
                && f.detail.contains("reason=split")
        }));

        // Output narrowing variants is Addition.
        let output_findings = run_rules(&old, &new, SchemaKind::Output);
        assert!(output_findings
            .iter()
            .any(|f| { f.rule_id == "VARIANT_NO_DELETE" && f.severity == Severity::Addition }));
    }

    #[test]
    fn test_constraints_and_object_closed_invert_for_output() {
        let looser = normalize(&json!({
            "properties": {
                "s": { "type": "string", "minLength": 1, "maxLength": 10 },
                "m": { "type": "object" }
            }
        }));
        let tighter = normalize(&json!({
            "properties": {
                "s": { "type": "string", "minLength": 2, "maxLength": 8 },
                "m": { "type": "object", "additionalProperties": false }
            }
        }));

        assert!(run_rules(&looser, &tighter, SchemaKind::Input)
            .iter()
            .all(|f| f.severity == Severity::Breaking));
        assert!(run_rules(&looser, &tighter, SchemaKind::Output)
            .iter()
            .all(|f| f.severity == Severity::Addition));

        assert!(run_rules(&tighter, &looser, SchemaKind::Input)
            .iter()
            .all(|f| f.severity == Severity::Addition));
        let output_relaxed = run_rules(&tighter, &looser, SchemaKind::Output);
        assert!(output_relaxed
            .iter()
            .any(|f| f.rule_id == "CONSTRAINT_RELAXED" && f.severity == Severity::Breaking));
        assert!(output_relaxed
            .iter()
            .any(|f| f.rule_id == "OBJECT_OPENED" && f.severity == Severity::Addition));
    }

    #[test]
    fn test_closed_enum_and_union_collapse() {
        let old = normalize(&json!({
            "$defs": {
                "InstrumentSpec": { "oneOf": [{ "const": "counter" }, { "const": "gauge" }] }
            },
            "properties": {
                "instrument": { "$ref": "#/$defs/InstrumentSpec" },
                "target": { "oneOf": [{ "type": "string" }, { "type": "integer" }] }
            }
        }));
        let new = normalize(&json!({
            "$defs": {
                "InstrumentSpec": { "oneOf": [{ "const": "counter" }, { "const": "gauge" }, { "const": "summary" }] }
            },
            "properties": {
                "instrument": { "$ref": "#/$defs/InstrumentSpec" },
                "target": { "type": "string" }
            }
        }));
        let findings = run_rules(&old, &new, SchemaKind::Input);
        assert!(findings.iter().any(|f| {
            f.rule_id == "CLOSED_ENUM_NO_ADD"
                && f.severity == Severity::Breaking
                && f.path == "$defs/InstrumentSpec"
        }));
        assert!(findings.iter().any(|f| {
            f.rule_id == "VARIANT_NO_DELETE"
                && f.severity == Severity::Breaking
                && f.path == "target"
                && f.detail.contains("integer")
        }));

        // Unlisted variant type on Input triggers VARIANT_POLICY_REQUIRED.
        let unlisted = normalize(&json!({
            "$defs": { "NewEnum": { "oneOf": [{ "const": "a" }, { "const": "b" }] } },
            "properties": { "e": { "$ref": "#/$defs/NewEnum" } }
        }));
        assert!(run_rules(&old, &unlisted, SchemaKind::Input)
            .iter()
            .any(|f| {
                f.rule_id == "VARIANT_POLICY_REQUIRED"
                    && f.severity == Severity::Policy
                    && f.path == "$defs/NewEnum"
            }));
        assert!(!run_rules(&old, &unlisted, SchemaKind::Output)
            .iter()
            .any(|f| f.rule_id == "VARIANT_POLICY_REQUIRED"));
    }

    #[test]
    fn test_const_default_and_allowlist() {
        let old = normalize(&json!({
            "type": "object",
            "required": ["r"],
            "properties": {
                "tag": { "const": "a" },
                "d": { "type": "string", "default": "x" },
                "r": { "type": "string" }
            }
        }));
        let new = normalize(&json!({
            "type": "object",
            "properties": {
                "tag": { "const": "b" },
                "d": { "type": "string", "default": "y" },
                "r": { "type": "string", "default": "z" }
            }
        }));
        let findings = run_rules(&old, &new, SchemaKind::Input);
        assert!(findings.iter().any(|f| f.rule_id == "CONST_NO_CHANGE"));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "DEFAULT_NO_CHANGE" && f.path == "d"));
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "DEFAULT_NO_CHANGE" && f.path == "r"));

        let allowlist = [AllowlistEntry {
            schema: "SemconvDefinitionV2",
            rule_id: "CONST_NO_CHANGE",
            path: "tag",
            reason: "bug fix",
        }];
        let (remaining, matched) = apply_allowlist("SemconvDefinitionV2", findings, &allowlist);
        assert_eq!(matched.len(), 1);
        assert!(!remaining.iter().any(|f| f.rule_id == "CONST_NO_CHANGE"));
    }
}
