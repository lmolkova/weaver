// SPDX-License-Identifier: Apache-2.0

//! Normalized representation of a JSON Schema keyed by property path.
//!
//! Resolves `$ref`, `oneOf`, `anyOf`, `allOf`, `items`, and map-valued `additionalProperties`
//! into a flat map of [`Node`]s so compatibility rules can ignore descriptions and `$defs`
//! inlining differences.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Flattened, normalized view of a JSON Schema.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct NormalizedSchema {
    /// Nodes keyed by dot/bracket path (`""` for root, `"a.b"` for properties,
    /// `"a[]"` for array items, `"a.*"` for map values).
    pub nodes: BTreeMap<String, Node>,
    /// Variant nodes in `$defs`, keyed by `$defs`-relative JSON pointer -> variant labels.
    pub variant_defs: BTreeMap<String, BTreeSet<String>>,
    /// Inline variant nodes under root `properties` (not in `$defs`), if any.
    pub root_inline_variants: BTreeSet<String>,
}

/// Numeric, string, and array constraints on a schema node.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Constraints {
    pub pattern: Option<String>,
    pub min_length: Option<u64>,
    pub max_length: Option<u64>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub min_items: Option<u64>,
    pub max_items: Option<u64>,
}

/// Normalized properties and constraints of a single path in a JSON Schema.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Node {
    /// True when this path corresponds to a named object property.
    pub is_property: bool,
    /// Allowed JSON types (`"string"`, `"integer"`, `"object"`, etc.).
    pub types: BTreeSet<String>,
    /// Property names unconditionally required on this object node.
    pub required: BTreeSet<String>,
    /// Value-level enum/const restrictions (`enum`, `const`, or `oneOf`/`anyOf` of `const`s).
    pub enum_values: BTreeSet<String>,
    /// Union branch labels from multi-branch `oneOf`/`anyOf` (excluding `null`).
    pub union_variants: BTreeSet<String>,
    /// Single `const` value when the node is a constant (not a union of variants).
    pub const_value: Option<Value>,
    /// Value/length/pattern constraints.
    pub constraints: Constraints,
    /// `Some(true)` if `additionalProperties: false`, `Some(false)` if explicitly open/typed.
    pub closed: Option<bool>,
    /// Default value declared on this node, if any.
    pub default: Option<Value>,
    /// `$defs` target names reached at this node.
    pub def_names: BTreeSet<String>,
}

impl NormalizedSchema {
    /// Returns the set of named property paths in this schema.
    pub fn property_paths(&self) -> BTreeSet<String> {
        self.nodes
            .iter()
            .filter(|(_, node)| node.is_property)
            .map(|(path, _)| path.clone())
            .collect()
    }
}

/// Normalizes a JSON Schema document into a flat [`NormalizedSchema`].
pub fn normalize(schema: &Value) -> NormalizedSchema {
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut normalized = NormalizedSchema::default();
    let mut visited = HashSet::new();
    visit(
        schema,
        &defs,
        "",
        false,
        true,
        &mut visited,
        &mut normalized,
    );
    if let Some(defs_val) = schema.get("$defs") {
        collect_variant_defs(defs_val, "", &mut normalized.variant_defs);
    }
    if let Some(props_val) = schema.get("properties") {
        let mut root_variants = BTreeMap::new();
        collect_variant_defs(props_val, "", &mut root_variants);
        normalized.root_inline_variants = root_variants.into_keys().collect();
    }
    normalized
}

fn visit(
    raw: &Value,
    defs: &serde_json::Map<String, Value>,
    path: &str,
    is_property: bool,
    is_path_entry: bool,
    visited: &mut HashSet<String>,
    out: &mut NormalizedSchema,
) {
    let node = out.nodes.entry(path.to_owned()).or_default();
    if is_property {
        node.is_property = true;
    }

    if let Some(ref_str) = raw.get("$ref").and_then(Value::as_str) {
        let name = ref_str
            .strip_prefix("#/$defs/")
            .unwrap_or(ref_str)
            .to_owned();
        let _ = node.def_names.insert(name.clone());
        if visited.insert(name.clone()) {
            if let Some(resolved) = defs.get(&name) {
                visit(resolved, defs, path, is_property, false, visited, out);
            }
            let _ = visited.remove(&name);
        }
    }

    // Re-borrow after `$ref` traversal so JSON Schema 2020-12 sibling keywords (e.g. `default`)
    // apply on top of the referenced definition.
    let node = out.nodes.entry(path.to_owned()).or_default();
    record_node_metadata(raw, node);

    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = raw.get(key).and_then(Value::as_array) {
            record_union_variants(branches, out.nodes.entry(path.to_owned()).or_default());
            for sub in branches {
                visit(sub, defs, path, is_property, false, visited, out);
            }
        }
    }

    if let Some(branches) = raw.get("allOf").and_then(Value::as_array) {
        for sub in branches {
            visit(sub, defs, path, is_property, false, visited, out);
        }
    }

    // Recompute `required` and `closed` combinator-accurately once per distinct path.
    if is_path_entry {
        let mut req_visited = HashSet::new();
        let req = effective_required(raw, defs, &mut req_visited);
        let mut closed_visited = HashSet::new();
        let closed = effective_closed(raw, defs, &mut closed_visited);
        if let Some(node) = out.nodes.get_mut(path) {
            node.required = req;
            node.closed = closed;
        }
    }

    if let Some(props) = raw.get("properties").and_then(Value::as_object) {
        for (field, child) in props {
            let child_path = if path.is_empty() {
                field.clone()
            } else {
                format!("{path}.{field}")
            };
            visit(child, defs, &child_path, true, true, visited, out);
        }
    }

    if let Some(items) = raw.get("items") {
        visit(items, defs, &format!("{path}[]"), false, true, visited, out);
    }

    if let Some(values) = raw.get("additionalProperties").filter(|v| v.is_object()) {
        visit(
            values,
            defs,
            &format!("{path}.*"),
            false,
            true,
            visited,
            out,
        );
    }
}

fn record_node_metadata(raw: &Value, node: &mut Node) {
    if let Some(ty) = raw.get("type") {
        match ty {
            Value::String(s) => {
                let _ = node.types.insert(s.clone());
            }
            Value::Array(arr) => {
                for s in arr.iter().filter_map(Value::as_str) {
                    let _ = node.types.insert(s.to_owned());
                }
            }
            _ => {}
        }
    }

    if let Some(req) = raw.get("required").and_then(Value::as_array) {
        for r in req.iter().filter_map(Value::as_str) {
            let _ = node.required.insert(r.to_owned());
        }
    }

    if let Some(values) = raw.get("enum").and_then(Value::as_array) {
        for v in values {
            let _ = node.enum_values.insert(format_variant_value(v));
            let _ = node.types.insert(json_value_type(v).to_owned());
        }
    }

    if let Some(c) = raw.get("const") {
        let _ = node.enum_values.insert(format_variant_value(c));
        let _ = node.types.insert(json_value_type(c).to_owned());
        if node.const_value.is_none() && node.enum_values.len() == 1 {
            node.const_value = Some(c.clone());
        } else {
            node.const_value = None;
        }
    }

    if let Some(p) = raw.get("pattern").and_then(Value::as_str) {
        node.constraints.pattern = Some(p.to_owned());
    }
    if let Some(v) = raw.get("minLength").and_then(Value::as_u64) {
        node.constraints.min_length = Some(v);
    }
    if let Some(v) = raw.get("maxLength").and_then(Value::as_u64) {
        node.constraints.max_length = Some(v);
    }
    if let Some(v) = raw.get("minimum").and_then(Value::as_f64) {
        node.constraints.minimum = Some(v);
    }
    if let Some(v) = raw.get("maximum").and_then(Value::as_f64) {
        node.constraints.maximum = Some(v);
    }
    if let Some(v) = raw.get("minItems").and_then(Value::as_u64) {
        node.constraints.min_items = Some(v);
    }
    if let Some(v) = raw.get("maxItems").and_then(Value::as_u64) {
        node.constraints.max_items = Some(v);
    }

    if let Some(def) = raw.get("default") {
        node.default = Some(def.clone());
    }
}

fn record_union_variants(branches: &[Value], node: &mut Node) {
    let non_null: Vec<&Value> = branches
        .iter()
        .filter(|b| b.get("type") != Some(&Value::String("null".to_owned())))
        .collect();
    if non_null.len() <= 1 {
        return;
    }
    node.const_value = None;
    for branch in non_null {
        if let Some(c) = branch.get("const") {
            let _ = node.enum_values.insert(format_variant_value(c));
        }
        let _ = node.union_variants.insert(extract_branch_label(branch, 0));
    }
}

/// Produces a stable label for a `oneOf`/`anyOf` branch, distinguishing tagged and inline objects
/// and typed arrays instead of collapsing them to `"object"` or `"array"`.
fn extract_branch_label(branch: &Value, depth: usize) -> String {
    if depth > 8 {
        return "...".to_owned();
    }
    if let Some(c) = branch.get("const") {
        return format_variant_value(c);
    }
    if let Some(ref_str) = branch.get("$ref").and_then(Value::as_str) {
        return ref_str.rsplit('/').next().unwrap_or(ref_str).to_owned();
    }
    if let Some(props) = branch.get("properties").and_then(Value::as_object) {
        let mut tags: Vec<String> = props
            .iter()
            .filter_map(|(k, v)| {
                v.get("const")
                    .map(|c| format!("{k}={}", format_variant_value(c)))
            })
            .collect();
        tags.sort();
        if !tags.is_empty() {
            return format!("object({})", tags.join(","));
        }
        let mut keys: Vec<String> = branch
            .get("required")
            .and_then(Value::as_array)
            .map(|req| {
                req.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_else(|| props.keys().cloned().collect());
        keys.sort();
        if !keys.is_empty() {
            return format!("object{{{}}}", keys.join(","));
        }
    }
    if let Some(items) = branch.get("items") {
        return format!("array<{}>", extract_branch_label(items, depth + 1));
    }
    if let Some(ty) = branch.get("type").and_then(Value::as_str) {
        return ty.to_owned();
    }
    branch.to_string()
}

fn is_null_branch(raw: &Value, defs: &serde_json::Map<String, Value>) -> bool {
    let resolved = resolve_ref(raw, defs);
    resolved.get("type") == Some(&Value::String("null".to_owned()))
}

fn is_object_schema(raw: &Value) -> bool {
    let has_object_type = match raw.get("type") {
        Some(Value::String(s)) => s == "object",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("object")),
        _ => false,
    };
    has_object_type
        || raw.get("properties").is_some()
        || raw.get("additionalProperties").is_some()
        || raw.get("required").is_some()
}

/// Computes the set of properties unconditionally required by `raw` (union over `allOf`,
/// intersection over non-null `oneOf`/`anyOf` branches).
fn effective_required(
    raw: &Value,
    defs: &serde_json::Map<String, Value>,
    visited: &mut HashSet<String>,
) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    if let Some(ref_str) = raw.get("$ref").and_then(Value::as_str) {
        let name = ref_str
            .strip_prefix("#/$defs/")
            .unwrap_or(ref_str)
            .to_owned();
        if visited.insert(name.clone()) {
            if let Some(resolved) = defs.get(&name) {
                result.extend(effective_required(resolved, defs, visited));
            }
            let _ = visited.remove(&name);
        }
    }
    if let Some(req) = raw.get("required").and_then(Value::as_array) {
        result.extend(req.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    if let Some(branches) = raw.get("allOf").and_then(Value::as_array) {
        for sub in branches {
            result.extend(effective_required(sub, defs, visited));
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = raw.get(key).and_then(Value::as_array) {
            let mut intersection: Option<BTreeSet<String>> = None;
            for sub in branches {
                if is_null_branch(sub, defs) {
                    continue;
                }
                let sub_req = effective_required(sub, defs, visited);
                intersection = Some(match intersection {
                    None => sub_req,
                    Some(acc) => acc.intersection(&sub_req).cloned().collect(),
                });
            }
            if let Some(common) = intersection {
                result.extend(common);
            }
        }
    }
    result
}

/// Computes whether an object schema is closed (`additionalProperties: false`).
///
/// Combines with OR across `allOf` and AND across non-null object branches of `oneOf`/`anyOf`,
/// treating omitted `additionalProperties` on an object schema as open (`false`).
fn effective_closed(
    raw: &Value,
    defs: &serde_json::Map<String, Value>,
    visited: &mut HashSet<String>,
) -> Option<bool> {
    let mut closed: Option<bool> = None;
    let merge_all_of = |acc: Option<bool>, next: Option<bool>| match (acc, next) {
        (Some(a), Some(b)) => Some(a || b),
        (a, None) => a,
        (None, b) => b,
    };

    if let Some(ref_str) = raw.get("$ref").and_then(Value::as_str) {
        let name = ref_str
            .strip_prefix("#/$defs/")
            .unwrap_or(ref_str)
            .to_owned();
        if visited.insert(name.clone()) {
            if let Some(resolved) = defs.get(&name) {
                closed = merge_all_of(closed, effective_closed(resolved, defs, visited));
            }
            let _ = visited.remove(&name);
        }
    }

    if let Some(ap) = raw.get("additionalProperties") {
        closed = merge_all_of(closed, Some(ap == &Value::Bool(false)));
    } else if is_object_schema(raw) {
        closed = merge_all_of(closed, Some(false));
    }

    if let Some(branches) = raw.get("allOf").and_then(Value::as_array) {
        for sub in branches {
            closed = merge_all_of(closed, effective_closed(sub, defs, visited));
        }
    }

    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = raw.get(key).and_then(Value::as_array) {
            let mut union_closed: Option<bool> = None;
            for sub in branches {
                if is_null_branch(sub, defs) {
                    continue;
                }
                if let Some(sub_closed) = effective_closed(sub, defs, visited) {
                    union_closed = Some(match union_closed {
                        None => sub_closed,
                        Some(acc) => acc && sub_closed,
                    });
                }
            }
            closed = merge_all_of(closed, union_closed);
        }
    }

    closed
}

fn resolve_ref<'a>(node: &'a Value, defs: &'a serde_json::Map<String, Value>) -> &'a Value {
    let mut cur = node;
    for _ in 0..8 {
        let Some(ref_str) = cur.get("$ref").and_then(Value::as_str) else {
            break;
        };
        let name = ref_str.strip_prefix("#/$defs/").unwrap_or(ref_str);
        match defs.get(name) {
            Some(next) => cur = next,
            None => break,
        }
    }
    cur
}

fn format_variant_value(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}

fn json_value_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Collects `$defs`-relative locations of variant nodes (excluding `Option`-style nullable wrappers)
/// along with their variant labels.
fn collect_variant_defs(
    node: &Value,
    location: &str,
    out: &mut BTreeMap<String, BTreeSet<String>>,
) {
    match node {
        Value::Object(obj) => {
            let branches = obj
                .get("oneOf")
                .or_else(|| obj.get("anyOf"))
                .or_else(|| obj.get("enum"))
                .and_then(Value::as_array);
            if let Some(branches) = branches {
                let non_null: Vec<&Value> = branches
                    .iter()
                    .filter(|b| b.get("type") != Some(&Value::String("null".to_owned())))
                    .collect();
                if non_null.len() > 1 {
                    let labels = extract_variant_labels(node);
                    let _ = out.insert(location.to_owned(), labels);
                }
            }
            for (key, child) in obj {
                let child_location = if location.is_empty() {
                    key.clone()
                } else {
                    format!("{location}/{key}")
                };
                collect_variant_defs(child, &child_location, out);
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                collect_variant_defs(item, &format!("{location}/{i}"), out);
            }
        }
        _ => {}
    }
}

fn extract_variant_labels(node: &Value) -> BTreeSet<String> {
    if let Some(values) = node.get("enum").and_then(Value::as_array) {
        return values.iter().map(format_variant_value).collect();
    }
    node.get("oneOf")
        .or_else(|| node.get("anyOf"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|b| b.get("type") != Some(&Value::String("null".to_owned())))
        .map(|branch| extract_branch_label(branch, 0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_normalize_basic_paths_and_types() {
        let schema = json!({
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": { "type": "string", "minLength": 1 },
                "items": {
                    "type": "array",
                    "items": { "type": "object", "properties": { "id": { "type": "string" } } }
                }
            }
        });
        let norm = normalize(&schema);
        let paths = norm.property_paths();
        assert!(paths.contains("name"));
        assert!(paths.contains("items"));
        assert!(paths.contains("items[].id"));
        assert!(norm.nodes[""].required.contains("name"));
        assert_eq!(norm.nodes["name"].constraints.min_length, Some(1));
    }

    #[test]
    fn test_normalize_ref_and_map_values() {
        let schema = json!({
            "$defs": {
                "Edge": { "type": "object", "properties": { "schema_url": { "type": "string" } } }
            },
            "properties": {
                "graph": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "array",
                        "items": { "$ref": "#/$defs/Edge" }
                    }
                },
                "strict": { "type": "object", "additionalProperties": false }
            }
        });
        let norm = normalize(&schema);
        let paths = norm.property_paths();
        assert!(paths.contains("graph.*[].schema_url"));
        assert!(!paths.iter().any(|p| p.starts_with("strict.")));
        assert_eq!(norm.nodes["strict"].closed, Some(true));
        assert!(norm.nodes["graph.*[]"].def_names.contains("Edge"));
    }

    #[test]
    fn test_normalize_ignores_descriptions_and_inlining() {
        let inlined = json!({
            "type": "object",
            "properties": {
                "a": { "type": "string", "description": "first" }
            }
        });
        let via_def = json!({
            "$defs": {
                "A": { "type": "string", "description": "second" }
            },
            "type": "object",
            "properties": {
                "a": { "$ref": "#/$defs/A" }
            }
        });
        let a = normalize(&inlined);
        let b = normalize(&via_def);
        assert_eq!(a.property_paths(), b.property_paths());
        assert_eq!(a.nodes["a"].types, b.nodes["a"].types);
    }

    #[test]
    fn test_normalize_union_intersects_required() {
        let schema = json!({
            "oneOf": [
                { "type": "object", "required": ["id", "brief"], "properties": { "id": { "type": "string" }, "brief": { "type": "string" } } },
                { "type": "object", "required": ["id"], "properties": { "id": { "type": "string" } } }
            ]
        });
        let norm = normalize(&schema);
        assert_eq!(norm.nodes[""].required, BTreeSet::from(["id".to_owned()]));
    }

    #[test]
    fn test_normalize_ref_sibling_keywords_and_nullable_nested_union() {
        let schema = json!({
            "$defs": {
                "Stability": { "oneOf": [{ "const": "development" }, { "const": "stable" }] },
                "Deprecated": {
                    "oneOf": [
                        { "type": "object", "required": ["reason", "renamed_to"], "additionalProperties": false },
                        { "type": "object", "required": ["reason"], "additionalProperties": false }
                    ]
                }
            },
            "type": "object",
            "properties": {
                "stability": { "$ref": "#/$defs/Stability", "default": "development" },
                "deprecated": { "anyOf": [{ "$ref": "#/$defs/Deprecated" }, { "type": "null" }] }
            }
        });
        let norm = normalize(&schema);
        assert_eq!(norm.nodes["stability"].default, Some(json!("development")));
        assert_eq!(
            norm.nodes["deprecated"].required,
            BTreeSet::from(["reason".to_owned()])
        );
        assert_eq!(norm.nodes["deprecated"].closed, Some(true));
    }

    #[test]
    fn test_normalize_closed_across_combinators() {
        let open_union = json!({
            "oneOf": [
                { "type": "object", "additionalProperties": false },
                { "type": "object", "properties": { "a": { "type": "string" } } }
            ]
        });
        assert_eq!(normalize(&open_union).nodes[""].closed, Some(false));

        let closed_all_of = json!({
            "allOf": [
                { "type": "object", "properties": { "a": { "type": "string" } } },
                { "type": "object", "additionalProperties": false }
            ]
        });
        assert_eq!(normalize(&closed_all_of).nodes[""].closed, Some(true));

        let nested_in_ref = json!({
            "$defs": {
                "Outer": {
                    "type": "object",
                    "properties": {
                        "inner": {
                            "oneOf": [
                                { "type": "object", "required": ["x", "y"], "additionalProperties": false },
                                { "type": "object", "required": ["x"], "additionalProperties": false }
                            ]
                        }
                    }
                }
            },
            "properties": {
                "outer": { "$ref": "#/$defs/Outer" }
            }
        });
        let norm = normalize(&nested_in_ref);
        assert_eq!(
            norm.nodes["outer.inner"].required,
            BTreeSet::from(["x".to_owned()])
        );
        assert_eq!(norm.nodes["outer.inner"].closed, Some(true));
    }

    #[test]
    fn test_normalize_variant_defs_and_tagged_labels() {
        let schema = json!({
            "$defs": {
                "Tagged": {
                    "oneOf": [
                        { "type": "object", "properties": { "reason": { "const": "renamed" } } },
                        { "type": "object", "properties": { "reason": { "const": "obsoleted" } } }
                    ]
                },
                "NullableWrapper": {
                    "anyOf": [
                        { "$ref": "#/$defs/Tagged" },
                        { "type": "null" }
                    ]
                }
            },
            "properties": {
                "inline_enum": { "enum": ["a", "b"] },
                "tagged": { "$ref": "#/$defs/NullableWrapper" }
            }
        });
        let norm = normalize(&schema);
        assert_eq!(
            norm.variant_defs.get("Tagged"),
            Some(&BTreeSet::from([
                "object(reason=obsoleted)".to_owned(),
                "object(reason=renamed)".to_owned(),
            ]))
        );
        assert!(!norm.variant_defs.contains_key("NullableWrapper"));
        assert!(norm.root_inline_variants.contains("inline_enum"));
    }
}
