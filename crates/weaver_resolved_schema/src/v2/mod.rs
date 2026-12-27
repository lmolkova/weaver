// SPDX-License-Identifier: Apache-2.0

//! Version 2 of semantic convention schema.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use schemars::{schema_for, JsonSchema};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use weaver_semconv::{
    forward_compat::{
        annotate_schema, check_recognized_annotations, close_schema_objects,
        is_strict_mode_enabled, parse_v2_minor, prune_unknown, DEFINITION_MINOR_VERSION,
    },
    schema_url::SchemaUrl,
    v2::deprecated::Deprecated,
    v2::CommonFields,
};
use weaver_version::v2::{RegistryChanges, SchemaChanges, SchemaItemChange};

use crate::v2::{
    attribute::Attribute, catalog::AttributeCatalog, refinements::Refinements, registry::Registry,
    stats::Stats,
};

pub mod attribute;
pub mod attribute_group;
pub mod catalog;
pub mod entity;
pub mod event;
pub mod metric;
pub mod provenance;
pub mod refinements;
pub mod registry;
pub mod span;
pub mod stats;

/// Version string denoting V2 resolved schema.
pub const V2_RESOLVED_FILE_FORMAT: &str = "resolved/2.0";

/// A Resolved Telemetry Schema.
/// A Resolved Telemetry Schema is self-contained and doesn't contain any
/// external references to other schemas or semantic conventions.
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ResolvedTelemetrySchema {
    /// Version of the file structure.
    /// Always `"resolved/2.0"` in this version.
    #[schemars(extend("const" = "resolved/2.0"))]
    pub file_format: String,
    /// Schema URL that this file is published at.
    pub schema_url: SchemaUrl,
    /// Catalog of attributes. Note: this will include duplicates for the same key.
    pub attribute_catalog: Vec<Attribute>,
    /// The registry that this schema belongs to.
    pub registry: Registry,
    /// Refinements for the registry
    pub refinements: Refinements,
    /// Every registry this schema was built from, direct and transitive, sorted by
    /// schema URL. A `DependencyRef` is an index into this set.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dependencies: BTreeSet<SchemaUrl>,
}

/// Returns the JSON schema of [`ResolvedTelemetrySchema`] with closed objects for
/// unknown-field detection and `requirement_level` allowed for legacy published schemas.
fn resolved_raw_schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let mut schema = serde_json::to_value(schema_for!(ResolvedTelemetrySchema))
            .expect("Failed to serialize resolved telemetry schema");
        close_schema_objects(
            &mut schema,
            &[
                "/$defs/EntityRefinement",
                "/$defs/EventRefinement",
                "/$defs/MetricRefinement",
                "/$defs/SpanRefinement",
                "/$defs/Provenance",
            ],
        );
        // `file_format` is validated before pruning; remove its `const` so newer minor values
        // don't look like a mismatched discriminator at the root.
        if let Some(ff) = schema
            .pointer_mut("/properties/file_format")
            .and_then(Value::as_object_mut)
        {
            _ = ff.remove("const");
        }
        for def in [
            "Entity",
            "Event",
            "Metric",
            "Span",
            "EntityRefinement",
            "EventRefinement",
            "MetricRefinement",
            "SpanRefinement",
        ] {
            if let Some(props) = schema
                .pointer_mut(&format!("/$defs/{def}/properties"))
                .and_then(Value::as_object_mut)
            {
                _ = props.insert("requirement_level".to_owned(), Value::Bool(true));
            }
        }
        schema
    })
}

/// Returns the JSON schema of [`ResolvedTelemetrySchema`] annotated with open-enum fallbacks.
fn resolved_pruning_schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| annotate_schema(resolved_raw_schema().clone()))
}

impl ResolvedTelemetrySchema {
    /// Deserializes a V2 resolved telemetry schema from a JSON/YAML value, applying forward
    /// compatibility rules for newer minor versions unless strict mode is enabled.
    pub fn from_value(
        value: Value,
        path_or_url: &str,
        warnings: &mut Vec<weaver_semconv::Error>,
    ) -> Result<Self, String> {
        Self::from_value_with_strict(value, path_or_url, is_strict_mode_enabled(), warnings)
    }

    /// Deserializes a V2 resolved telemetry schema from a JSON/YAML value with an explicit
    /// `strict` override.
    pub fn from_value_with_strict(
        value: Value,
        path_or_url: &str,
        strict: bool,
        warnings: &mut Vec<weaver_semconv::Error>,
    ) -> Result<Self, String> {
        Self::from_value_with_strict_and_deserializer(
            value,
            path_or_url,
            strict,
            warnings,
            |v, _| serde_json::from_value(v.clone()).map_err(|e| e.to_string()),
        )
    }

    /// Deserializes a V2 resolved telemetry schema from a JSON/YAML value with an explicit
    /// `strict` override and custom deserializer (allowing YAML-aware deserialization).
    pub fn from_value_with_strict_and_deserializer<F>(
        mut value: Value,
        path_or_url: &str,
        strict: bool,
        warnings: &mut Vec<weaver_semconv::Error>,
        deserialize: F,
    ) -> Result<Self, String>
    where
        F: FnOnce(&Value, bool) -> Result<Self, String>,
    {
        let file_format = match value.get("file_format") {
            Some(Value::String(s)) => s.as_str(),
            Some(other) => {
                return Err(format!(
                    "invalid type for `file_format`: expected string, got {other}"
                ));
            }
            None => return Err("missing required field 'file_format'".to_owned()),
        };
        let minor = parse_v2_minor(file_format, "resolved").ok_or_else(|| {
            format!("Unsupported file_format '{file_format}'. Expected 'resolved/2.<minor>'.")
        })?;
        let lenient = !strict && minor > DEFINITION_MINOR_VERSION;

        let annotation_issues = check_recognized_annotations(&value);
        if !annotation_issues.is_empty() && !lenient {
            return Err(format!(
                "Invalid recognized annotation(s): {}",
                annotation_issues.join(", ")
            ));
        }

        if lenient {
            let ignored = prune_unknown(&mut value, resolved_pruning_schema());
            let schema = deserialize(&value, !ignored.is_empty())?;
            let declared_format = format!("resolved/2.{minor}");
            for detail in annotation_issues.into_iter().chain(ignored) {
                warnings.push(weaver_semconv::Error::IgnoredNewerFormatContent {
                    path: path_or_url.to_owned(),
                    file_format: declared_format.clone(),
                    detail,
                });
            }
            return Ok(schema);
        }

        let schema = deserialize(&value, false)?;
        let unknown = prune_unknown(&mut value, resolved_raw_schema());
        if !unknown.is_empty() {
            return Err(format!("unknown field(s): {}", unknown.join(", ")));
        }
        Ok(schema)
    }

    /// Statistics about this schema.
    pub fn stats(&self) -> Stats {
        Stats {
            registry: self.registry.stats(&self.attribute_catalog),
            refinements: self.refinements.stats(),
        }
    }

    /// Generate a diff between the current schema (must be the most recent one)
    /// and a baseline schema.
    #[must_use]
    pub fn diff(&self, baseline_schema: &ResolvedTelemetrySchema) -> SchemaChanges {
        SchemaChanges {
            head_schema_url: self.schema_url.clone(),
            baseline_schema_url: baseline_schema.schema_url.clone(),
            registry: self.registry_diff(baseline_schema),
        }
    }

    #[must_use]
    fn registry_diff(&self, baseline_schema: &ResolvedTelemetrySchema) -> RegistryChanges {
        RegistryChanges {
            attribute_changes: self.registry_attribute_diff(baseline_schema),
            attribute_group_changes: diff_signals(
                &self.registry.attribute_groups,
                &baseline_schema.registry.attribute_groups,
            ),
            entity_changes: diff_signals(
                &self.registry.entities,
                &baseline_schema.registry.entities,
            ),
            event_changes: diff_signals(&self.registry.events, &baseline_schema.registry.events),
            metric_changes: diff_signals(&self.registry.metrics, &baseline_schema.registry.metrics),
            span_changes: diff_signals(&self.registry.spans, &baseline_schema.registry.spans),
        }
    }

    #[must_use]
    fn registry_attribute_diff(
        &self,
        baseline_schema: &ResolvedTelemetrySchema,
    ) -> Vec<SchemaItemChange> {
        let latest_attributes = self.registry_attribute_map();
        let baseline_attributes = baseline_schema.registry_attribute_map();
        diff_signals_by_hash(&latest_attributes, &baseline_attributes)
    }

    /// Get the registry attributes of the resolved telemetry schema in a fast lookup map.
    fn registry_attribute_map(&self) -> HashMap<&str, &Attribute> {
        self.registry
            .attributes
            .iter()
            .filter_map(|r| self.attribute_catalog.attribute(r))
            .map(|a| (a.key.as_str(), a))
            .collect()
    }
}

/// A trait that defines a signal, used for performing "diff"
pub trait Signal {
    /// The id of the signal.
    fn id(&self) -> &str;
    /// The common fields for the signal.
    fn common(&self) -> &CommonFields;
}

/// Diffs signal registries.
#[must_use]
fn diff_signals<T: Signal>(latest: &[T], baseline: &[T]) -> Vec<SchemaItemChange> {
    let baseline_signals: HashMap<&str, &T> = baseline.iter().map(|s| (s.id(), s)).collect();
    let latest_signals: HashMap<&str, &T> = latest.iter().map(|s| (s.id(), s)).collect();
    diff_signals_by_hash(&latest_signals, &baseline_signals)
}

/// Finds the difference between two signal registries using a hash into the signal id.
fn diff_signals_by_hash<T: Signal>(
    latest: &HashMap<&str, &T>,
    baseline: &HashMap<&str, &T>,
) -> Vec<SchemaItemChange> {
    let mut changes: Vec<SchemaItemChange> = Vec::new();
    for (&signal_id, latest_signal) in latest.iter() {
        let baseline_signal = baseline.get(signal_id);
        if let Some(baseline_signal) = baseline_signal {
            if let Some(deprecated) = latest_signal.common().deprecated.as_ref() {
                if let Some(baseline_deprecated) = baseline_signal.common().deprecated.as_ref() {
                    if deprecated == baseline_deprecated {
                        continue;
                    }
                }

                match deprecated {
                    Deprecated::Renamed {
                        renamed_to: rename_to,
                        note,
                    } => {
                        changes.push(SchemaItemChange::Renamed {
                            old_name: signal_id.to_owned(),
                            new_name: rename_to.clone(),
                            note: note.clone(),
                        });
                    }
                    Deprecated::Obsoleted { note } => {
                        changes.push(SchemaItemChange::Obsoleted {
                            name: signal_id.to_owned(),
                            note: note.clone(),
                        });
                    }
                    Deprecated::Uncategorized { note } => {
                        changes.push(SchemaItemChange::Uncategorized {
                            name: signal_id.to_owned(),
                            note: note.clone(),
                        });
                    }
                }
            }
        } else {
            changes.push(SchemaItemChange::Added {
                name: signal_id.to_owned(),
            });
        }
    }
    for signal_name in baseline.keys() {
        if !latest.contains_key(signal_name) {
            changes.push(SchemaItemChange::Removed {
                name: (*signal_name).to_owned(),
            });
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::attribute::{Attribute as AttributeV2, AttributeRef};
    use crate::v2::entity::Entity;
    use crate::v2::event::Event;
    use crate::v2::metric::Metric;
    use weaver_semconv::v2::stability::Stability;

    #[test]
    fn no_diff() {
        let mut baseline = empty_v2_schema();
        baseline.attribute_catalog.push(AttributeV2 {
            key: "test.key".to_owned(),
            r#type: weaver_semconv::v2::attribute::AttributeType::PrimitiveOrArray(
                weaver_semconv::v2::attribute::PrimitiveOrArrayTypeSpec::String,
            ),
            examples: None,
            common: CommonFields {
                brief: "test brief".to_owned(),
                note: Some("test note".to_owned()),
                stability: Stability::Stable,
                deprecated: None,
                annotations: Default::default(),
            },
            provenance: Default::default(),
        });
        baseline.registry.attributes.push(AttributeRef(0));
        let changes = baseline.diff(&baseline);
        assert!(changes.is_empty());
    }

    #[test]
    fn attribute_renamed_without_note_diff() {
        let attr = |key: &str, deprecated: Option<Deprecated>| AttributeV2 {
            key: key.to_owned(),
            r#type: weaver_semconv::v2::attribute::AttributeType::PrimitiveOrArray(
                weaver_semconv::v2::attribute::PrimitiveOrArrayTypeSpec::String,
            ),
            examples: None,
            common: CommonFields {
                brief: "test brief".to_owned(),
                note: None,
                stability: Stability::Stable,
                deprecated,
                annotations: Default::default(),
            },
            provenance: Default::default(),
        };
        let mut baseline = empty_v2_schema();
        baseline.attribute_catalog.push(attr("test.key", None));
        baseline.registry.attributes.push(AttributeRef(0));
        let mut latest = empty_v2_schema();
        latest.attribute_catalog.push(attr(
            "test.key",
            Some(Deprecated::Renamed {
                renamed_to: "test.key.new".to_owned(),
                note: None,
            }),
        ));
        latest.registry.attributes.push(AttributeRef(0));

        let diff = latest.diff(&baseline);
        let [change] = diff.registry.attribute_changes.as_slice() else {
            panic!("Expected one change: {diff:?}");
        };
        assert_eq!(
            serde_json::to_value(change).unwrap(),
            serde_json::json!({
                "type": "renamed",
                "old_name": "test.key",
                "new_name": "test.key.new",
            })
        );
    }

    #[test]
    fn attribute_diff() {
        let mut baseline = empty_v2_schema();
        baseline.attribute_catalog.push(AttributeV2 {
            key: "test.key".to_owned(),
            r#type: weaver_semconv::v2::attribute::AttributeType::PrimitiveOrArray(
                weaver_semconv::v2::attribute::PrimitiveOrArrayTypeSpec::String,
            ),
            examples: None,
            common: CommonFields {
                brief: "test brief".to_owned(),
                note: Some("test note".to_owned()),
                stability: Stability::Stable,
                deprecated: None,
                annotations: Default::default(),
            },
            provenance: Default::default(),
        });
        baseline.registry.attributes.push(AttributeRef(0));
        let mut latest = empty_v2_schema();
        latest.attribute_catalog.push(AttributeV2 {
            key: "test.key".to_owned(),
            r#type: weaver_semconv::v2::attribute::AttributeType::PrimitiveOrArray(
                weaver_semconv::v2::attribute::PrimitiveOrArrayTypeSpec::String,
            ),
            examples: None,
            common: CommonFields {
                brief: "test brief".to_owned(),
                note: Some("test note".to_owned()),
                stability: Stability::Stable,
                deprecated: Some(Deprecated::Renamed {
                    renamed_to: "test.key.new".to_owned(),
                    note: Some("hated it".to_owned()),
                }),
                annotations: Default::default(),
            },
            provenance: Default::default(),
        });
        latest.attribute_catalog.push(AttributeV2 {
            key: "test.key.new".to_owned(),
            r#type: weaver_semconv::v2::attribute::AttributeType::PrimitiveOrArray(
                weaver_semconv::v2::attribute::PrimitiveOrArrayTypeSpec::String,
            ),
            examples: None,
            common: CommonFields {
                brief: "test brief".to_owned(),
                note: Some("test note".to_owned()),
                stability: Stability::Stable,
                deprecated: None,
                annotations: Default::default(),
            },
            provenance: Default::default(),
        });
        latest.registry.attributes.push(AttributeRef(0));
        latest.registry.attributes.push(AttributeRef(1));
        let diff = latest.diff(&baseline);
        assert!(!diff.is_empty());
        for attr_change in diff.registry.attribute_changes.iter() {
            match attr_change {
                SchemaItemChange::Renamed {
                    old_name,
                    new_name,
                    note,
                } => {
                    assert_eq!(old_name, "test.key");
                    assert_eq!(new_name, "test.key.new");
                    assert_eq!(note.as_deref(), Some("hated it"));
                }
                SchemaItemChange::Added { name } => {
                    assert_eq!(name, "test.key.new");
                }
                c => panic!("Unexpected change type: {:?}", c),
            }
        }
    }

    #[test]
    fn v2_detect_metric_removed() {
        let mut baseline = empty_v2_schema();
        baseline.registry.metrics.push(Metric {
            requirement_level: None,
            name: "http".to_owned().into(),
            instrument: weaver_semconv::v2::metric::InstrumentSpec::UpDownCounter,
            unit: "s".to_owned(),
            attributes: vec![],
            entity_associations: vec![],
            common: CommonFields::default(),
            provenance: Default::default(),
        });
        let mut latest = empty_v2_schema();
        latest.registry.metrics.push(Metric {
            requirement_level: None,
            name: "http.renamed".to_owned().into(),
            instrument: weaver_semconv::v2::metric::InstrumentSpec::UpDownCounter,
            unit: "s".to_owned(),
            attributes: vec![],
            entity_associations: vec![],
            common: CommonFields::default(),
            provenance: Default::default(),
        });
        let diff = latest.diff(&baseline);
        assert!(!diff.is_empty());
        for change in diff.registry.metric_changes.iter() {
            match change {
                SchemaItemChange::Added { name } => {
                    assert_eq!(name, "http.renamed");
                }
                SchemaItemChange::Removed { name } => {
                    assert_eq!(name, "http");
                }
                c => panic!("Unexpected change type: {:?}", c),
            }
        }
    }

    #[test]
    fn v2_detect_entity_uncategorized_deprecation() {
        let mut baseline = empty_v2_schema();
        baseline.registry.entities.push(Entity {
            requirement_level: None,
            common: CommonFields::default(),
            r#type: "test.entity".to_owned().into(),
            identity: vec![],
            description: vec![],
            provenance: Default::default(),
        });
        let mut latest = empty_v2_schema();
        latest.registry.entities.push(Entity {
            requirement_level: None,
            common: CommonFields {
                deprecated: Some(Deprecated::Uncategorized {
                    note: "note".to_owned(),
                }),
                ..Default::default()
            },
            r#type: "test.entity".to_owned().into(),
            identity: vec![],
            description: vec![],
            provenance: Default::default(),
        });
        let diff = latest.diff(&baseline);
        assert!(!diff.is_empty());
        for change in diff.registry.entity_changes.iter() {
            match change {
                SchemaItemChange::Uncategorized { name, note } => {
                    assert_eq!(name, "test.entity");
                    assert_eq!(note, "note");
                }
                c => panic!("Unexpected change type: {:?}", c),
            }
        }
    }

    #[test]
    fn v2_detect_event_obsoleted() {
        let mut baseline = empty_v2_schema();
        baseline.registry.events.push(Event {
            requirement_level: None,
            common: CommonFields::default(),
            name: "test.event".to_owned().into(),
            attributes: vec![],
            entity_associations: vec![],
            provenance: Default::default(),
        });
        let mut latest = empty_v2_schema();
        latest.registry.events.push(Event {
            requirement_level: None,
            name: "test.event".to_owned().into(),
            attributes: vec![],
            entity_associations: vec![],
            common: CommonFields {
                deprecated: Some(Deprecated::Obsoleted {
                    note: "note".to_owned(),
                }),
                ..Default::default()
            },
            provenance: Default::default(),
        });
        let diff = latest.diff(&baseline);
        assert!(!diff.is_empty());
        for change in diff.registry.event_changes.iter() {
            match change {
                SchemaItemChange::Obsoleted { name, note } => {
                    assert_eq!(name, "test.event");
                    assert_eq!(note, "note");
                }
                c => panic!("Unexpected change type: {:?}", c),
            }
        }
    }

    #[test]
    fn v2_detect_span_and_attribute_group_diff() {
        let mut baseline = empty_v2_schema();
        baseline.registry.spans.push(span::Span {
            requirement_level: None,
            links: vec![],
            r#type: "http.client".to_owned().into(),
            kind: weaver_semconv::v2::span::SpanKindSpec::Client,
            name: weaver_semconv::v2::span::SpanName {
                note: Some("HTTP".to_owned()),
                ..Default::default()
            },
            attributes: vec![],
            entity_associations: vec![],
            common: CommonFields::default(),
            provenance: Default::default(),
        });
        baseline
            .registry
            .attribute_groups
            .push(attribute_group::AttributeGroup {
                id: "http.client.group".to_owned().into(),
                attributes: vec![],
                common: CommonFields::default(),
                provenance: Default::default(),
            });

        let mut latest = empty_v2_schema();
        latest.registry.spans.push(span::Span {
            requirement_level: None,
            links: vec![],
            r#type: "http.client".to_owned().into(),
            kind: weaver_semconv::v2::span::SpanKindSpec::Client,
            name: weaver_semconv::v2::span::SpanName {
                note: Some("HTTP".to_owned()),
                ..Default::default()
            },
            attributes: vec![],
            entity_associations: vec![],
            common: CommonFields {
                deprecated: Some(Deprecated::Renamed {
                    renamed_to: "http.client.v2".to_owned(),
                    note: Some("Use v2".to_owned()),
                }),
                ..Default::default()
            },
            provenance: Default::default(),
        });
        latest
            .registry
            .attribute_groups
            .push(attribute_group::AttributeGroup {
                id: "http.server.group".to_owned().into(),
                attributes: vec![],
                common: CommonFields::default(),
                provenance: Default::default(),
            });

        let diff = latest.diff(&baseline);
        assert!(!diff.is_empty());
        assert_eq!(diff.registry.span_changes.len(), 1);
        match &diff.registry.span_changes[0] {
            SchemaItemChange::Renamed {
                old_name,
                new_name,
                note,
            } => {
                assert_eq!(old_name, "http.client");
                assert_eq!(new_name, "http.client.v2");
                assert_eq!(note.as_deref(), Some("Use v2"));
            }
            c => panic!("Unexpected span change: {:?}", c),
        }

        // Attribute group changes: http.server.group added, http.client.group removed
        assert_eq!(diff.registry.attribute_group_changes.len(), 2);
    }

    #[test]
    fn v2_detect_unchanged_deprecation_skips_diff() {
        let mut baseline = empty_v2_schema();
        let dep = Some(Deprecated::Obsoleted {
            note: "same note".to_owned(),
        });
        baseline.registry.events.push(Event {
            requirement_level: None,
            name: "same.event".to_owned().into(),
            attributes: vec![],
            entity_associations: vec![],
            common: CommonFields {
                deprecated: dep.clone(),
                ..Default::default()
            },
            provenance: Default::default(),
        });
        let mut latest = empty_v2_schema();
        latest.registry.events.push(Event {
            requirement_level: None,
            name: "same.event".to_owned().into(),
            attributes: vec![],
            entity_associations: vec![],
            common: CommonFields {
                deprecated: dep,
                ..Default::default()
            },
            provenance: Default::default(),
        });
        let diff = latest.diff(&baseline);
        assert!(diff.registry.event_changes.is_empty());
    }

    #[test]
    fn v2_resolved_schema_stats() {
        use std::collections::BTreeMap;
        use weaver_semconv::v2::attribute::{
            AttributeType, BasicRequirementLevelSpec, EnumEntriesSpec, PrimitiveOrArrayTypeSpec,
            RequirementLevel, ValueSpec,
        };
        use weaver_semconv::v2::metric::InstrumentSpec;
        use weaver_semconv::v2::span::{SpanKindSpec, SpanName};

        let catalog = vec![
            AttributeV2 {
                key: "http.status_code".to_owned(),
                r#type: AttributeType::PrimitiveOrArray(PrimitiveOrArrayTypeSpec::Int),
                examples: None,
                common: CommonFields {
                    brief: "HTTP response status code".to_owned(),
                    note: None,
                    stability: Stability::Stable,
                    deprecated: None,
                    annotations: BTreeMap::new(),
                },
                provenance: Default::default(),
            },
            AttributeV2 {
                key: "http.request.method".to_owned(),
                r#type: AttributeType::Enum {
                    members: vec![
                        EnumEntriesSpec {
                            id: "GET".to_owned(),
                            value: ValueSpec::String("GET".to_owned()),
                            brief: None,
                            note: None,
                            stability: Stability::Development,
                            deprecated: None,
                            annotations: None,
                        },
                        EnumEntriesSpec {
                            id: "POST".to_owned(),
                            value: ValueSpec::String("POST".to_owned()),
                            brief: None,
                            note: None,
                            stability: Stability::Development,
                            deprecated: None,
                            annotations: None,
                        },
                        EnumEntriesSpec {
                            id: "DELETE".to_owned(),
                            value: ValueSpec::String("DELETE".to_owned()),
                            brief: None,
                            note: None,
                            stability: Stability::Development,
                            deprecated: None,
                            annotations: None,
                        },
                    ],
                },
                examples: None,
                common: CommonFields {
                    brief: "HTTP method".to_owned(),
                    note: None,
                    stability: Stability::Stable,
                    deprecated: None,
                    annotations: BTreeMap::new(),
                },
                provenance: Default::default(),
            },
            AttributeV2 {
                key: "network.peer.address".to_owned(),
                r#type: AttributeType::PrimitiveOrArray(PrimitiveOrArrayTypeSpec::String),
                examples: None,
                common: CommonFields {
                    brief: "Peer address".to_owned(),
                    note: None,
                    stability: Stability::Alpha,
                    deprecated: None,
                    annotations: BTreeMap::new(),
                },
                provenance: Default::default(),
            },
            AttributeV2 {
                key: "k8s.pod.name".to_owned(),
                r#type: AttributeType::PrimitiveOrArray(PrimitiveOrArrayTypeSpec::String),
                examples: None,
                common: CommonFields {
                    brief: "Pod name".to_owned(),
                    note: None,
                    stability: Stability::Beta,
                    deprecated: None,
                    annotations: BTreeMap::new(),
                },
                provenance: Default::default(),
            },
            AttributeV2 {
                key: "deprecated.old_metric_tag".to_owned(),
                r#type: AttributeType::PrimitiveOrArray(PrimitiveOrArrayTypeSpec::Boolean),
                examples: None,
                common: CommonFields {
                    brief: "Old tag".to_owned(),
                    note: Some("Use new tag".to_owned()),
                    stability: Stability::Development,
                    deprecated: Some(Deprecated::Obsoleted {
                        note: "Replaced".to_owned(),
                    }),
                    annotations: BTreeMap::new(),
                },
                provenance: Default::default(),
            },
        ];

        let schema = ResolvedTelemetrySchema {
            file_format: V2_RESOLVED_FILE_FORMAT.to_owned(),
            schema_url: "http://test/schemas/1.0"
                .try_into()
                .expect("Should be valid schema url"),
            attribute_catalog: catalog,
            registry: Registry {
                attributes: vec![
                    AttributeRef(0),
                    AttributeRef(1),
                    AttributeRef(2),
                    AttributeRef(3),
                    AttributeRef(4),
                ],
                spans: vec![
                    span::Span {
                        requirement_level: None,
                        links: vec![],
                        r#type: "http.server.request".to_owned().into(),
                        kind: SpanKindSpec::Server,
                        name: SpanName {
                            note: Some("HTTP server span".to_owned()),
                            ..Default::default()
                        },
                        attributes: vec![span::SpanAttributeRef {
                            base: AttributeRef(0),
                            requirement_level: RequirementLevel::Basic(
                                BasicRequirementLevelSpec::Required,
                            ),
                            sampling_relevant: Some(false),
                        }],
                        entity_associations: vec![],
                        common: CommonFields {
                            brief: "Server request span".to_owned(),
                            note: None,
                            stability: Stability::Stable,
                            deprecated: None,
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                    span::Span {
                        requirement_level: None,
                        links: vec![],
                        r#type: "internal.processing".to_owned().into(),
                        kind: SpanKindSpec::Internal,
                        name: SpanName {
                            note: Some("Background processing".to_owned()),
                            ..Default::default()
                        },
                        attributes: vec![],
                        entity_associations: vec![],
                        common: CommonFields {
                            brief: "Internal background compute".to_owned(),
                            note: Some("Worker processing".to_owned()),
                            stability: Stability::Development,
                            deprecated: Some(Deprecated::Obsoleted {
                                note: "Deprecated worker".to_owned(),
                            }),
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                ],
                metrics: vec![
                    Metric {
                        requirement_level: None,
                        name: "http.server.duration".to_owned().into(),
                        instrument: InstrumentSpec::Histogram,
                        unit: "ms".to_owned(),
                        attributes: vec![],
                        entity_associations: vec![],
                        common: CommonFields {
                            brief: "Server request duration".to_owned(),
                            note: None,
                            stability: Stability::Stable,
                            deprecated: None,
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                    Metric {
                        requirement_level: None,
                        name: "system.memory.usage".to_owned().into(),
                        instrument: InstrumentSpec::Gauge,
                        unit: "By".to_owned(),
                        attributes: vec![],
                        entity_associations: vec![],
                        common: CommonFields {
                            brief: "Memory usage".to_owned(),
                            note: Some("RAM usage in bytes".to_owned()),
                            stability: Stability::Beta,
                            deprecated: None,
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                    Metric {
                        requirement_level: None,
                        name: "rpc.client.requests".to_owned().into(),
                        instrument: InstrumentSpec::Counter,
                        unit: "{requests}".to_owned(),
                        attributes: vec![],
                        entity_associations: vec![],
                        common: CommonFields {
                            brief: "RPC requests".to_owned(),
                            note: None,
                            stability: Stability::Development,
                            deprecated: Some(Deprecated::Obsoleted {
                                note: "Use v2".to_owned(),
                            }),
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                ],
                events: vec![
                    Event {
                        requirement_level: None,
                        name: "process.crash".to_owned().into(),
                        attributes: vec![],
                        entity_associations: vec![],
                        common: CommonFields {
                            brief: "Process crashed".to_owned(),
                            note: Some("Crash stacktrace included".to_owned()),
                            stability: Stability::Stable,
                            deprecated: None,
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                    Event {
                        requirement_level: None,
                        name: "user.auth_fail".to_owned().into(),
                        attributes: vec![],
                        entity_associations: vec![],
                        common: CommonFields {
                            brief: "User auth failed".to_owned(),
                            note: None,
                            stability: Stability::Beta,
                            deprecated: Some(Deprecated::Obsoleted {
                                note: "Replaced with security event".to_owned(),
                            }),
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                ],
                entities: vec![
                    Entity {
                        requirement_level: None,
                        r#type: "k8s.pod".to_owned().into(),
                        identity: vec![AttributeRef(3), AttributeRef(2)],
                        description: vec![],
                        common: CommonFields {
                            brief: "Kubernetes pod".to_owned(),
                            note: None,
                            stability: Stability::Stable,
                            deprecated: None,
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                    Entity {
                        requirement_level: None,
                        r#type: "host".to_owned().into(),
                        identity: vec![AttributeRef(2)],
                        description: vec![],
                        common: CommonFields {
                            brief: "Host machine".to_owned(),
                            note: Some("Physical or VM host".to_owned()),
                            stability: Stability::Alpha,
                            deprecated: None,
                            annotations: BTreeMap::new(),
                        },
                        provenance: Default::default(),
                    },
                ],
                attribute_groups: vec![
                    attribute_group::AttributeGroup {
                        id: "http.client.headers".to_owned().into(),
                        attributes: vec![],
                        common: CommonFields::default(),
                        provenance: Default::default(),
                    },
                    attribute_group::AttributeGroup {
                        id: "network.connection".to_owned().into(),
                        attributes: vec![],
                        common: CommonFields::default(),
                        provenance: Default::default(),
                    },
                ],
            },
            refinements: Refinements {
                spans: vec![span::SpanRefinement {
                    id: "http.server.request".to_owned().into(),
                    span: span::Span {
                        requirement_level: None,
                        links: vec![],
                        r#type: "http.server.request".to_owned().into(),
                        kind: SpanKindSpec::Server,
                        name: SpanName {
                            note: Some("HTTP server span".to_owned()),
                            ..Default::default()
                        },
                        attributes: vec![],
                        entity_associations: vec![],
                        common: CommonFields::default(),
                        provenance: Default::default(),
                    },
                }],
                metrics: vec![],
                events: vec![],
                entities: vec![],
            },
            dependencies: BTreeSet::new(),
        };

        let stats = schema.stats();

        // Validate attribute statistics
        assert_eq!(stats.registry.attributes.attribute_count, 5);
        assert_eq!(
            stats
                .registry
                .attributes
                .attribute_type_breakdown
                .get("int"),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .attributes
                .attribute_type_breakdown
                .get("string"),
            Some(&2)
        );
        assert_eq!(
            stats
                .registry
                .attributes
                .attribute_type_breakdown
                .get("enum(card:003)"),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .attributes
                .attribute_type_breakdown
                .get("boolean"),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .attributes
                .stability_breakdown
                .get(&Stability::Stable),
            Some(&2)
        );
        assert_eq!(
            stats
                .registry
                .attributes
                .stability_breakdown
                .get(&Stability::Alpha),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .attributes
                .stability_breakdown
                .get(&Stability::Beta),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .attributes
                .stability_breakdown
                .get(&Stability::Development),
            Some(&1)
        );
        assert_eq!(stats.registry.attributes.deprecated_count, 1);

        // Validate span statistics
        assert_eq!(stats.registry.spans.common.count, 2);
        assert_eq!(
            stats
                .registry
                .spans
                .span_kind_breakdown
                .get(&SpanKindSpec::Server),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .spans
                .span_kind_breakdown
                .get(&SpanKindSpec::Internal),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .spans
                .common
                .stability_breakdown
                .get(&Stability::Stable),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .spans
                .common
                .stability_breakdown
                .get(&Stability::Development),
            Some(&1)
        );
        assert_eq!(stats.registry.spans.common.total_with_note, 1);
        assert_eq!(stats.registry.spans.common.deprecated_count, 1);

        // Validate metric statistics
        assert_eq!(stats.registry.metrics.common.count, 3);
        assert_eq!(
            stats
                .registry
                .metrics
                .instrument_breakdown
                .get(&InstrumentSpec::Histogram),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .metrics
                .instrument_breakdown
                .get(&InstrumentSpec::Gauge),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .metrics
                .instrument_breakdown
                .get(&InstrumentSpec::Counter),
            Some(&1)
        );
        assert_eq!(stats.registry.metrics.unit_breakdown.get("ms"), Some(&1));
        assert_eq!(stats.registry.metrics.unit_breakdown.get("By"), Some(&1));
        assert_eq!(
            stats.registry.metrics.unit_breakdown.get("{requests}"),
            Some(&1)
        );
        assert_eq!(stats.registry.metrics.metric_names.len(), 3);
        assert!(stats
            .registry
            .metrics
            .metric_names
            .contains("http.server.duration"));
        assert!(stats
            .registry
            .metrics
            .metric_names
            .contains("system.memory.usage"));
        assert!(stats
            .registry
            .metrics
            .metric_names
            .contains("rpc.client.requests"));
        assert_eq!(stats.registry.metrics.common.total_with_note, 1);
        assert_eq!(stats.registry.metrics.common.deprecated_count, 1);

        // Validate event statistics
        assert_eq!(stats.registry.events.common.count, 2);
        assert!(stats.registry.events.event_names.contains("process.crash"));
        assert!(stats.registry.events.event_names.contains("user.auth_fail"));
        assert_eq!(stats.registry.events.common.total_with_note, 1);
        assert_eq!(stats.registry.events.common.deprecated_count, 1);

        // Validate entity statistics
        assert_eq!(stats.registry.entities.common.count, 2);
        assert!(stats.registry.entities.entity_types.contains("k8s.pod"));
        assert!(stats.registry.entities.entity_types.contains("host"));
        assert_eq!(
            stats
                .registry
                .entities
                .entity_identity_length_distribution
                .get(&2),
            Some(&1)
        );
        assert_eq!(
            stats
                .registry
                .entities
                .entity_identity_length_distribution
                .get(&1),
            Some(&1)
        );
        assert_eq!(stats.registry.entities.common.total_with_note, 1);

        // Validate attribute group statistics
        assert_eq!(stats.registry.attribute_groups.common.count, 2);
    }

    fn empty_v2_schema() -> ResolvedTelemetrySchema {
        ResolvedTelemetrySchema {
            file_format: V2_RESOLVED_FILE_FORMAT.to_owned(),
            schema_url: "http://test/schemas/1.0"
                .try_into()
                .expect("Should be valid schema url"),
            attribute_catalog: vec![],
            registry: Registry {
                attributes: vec![],
                attribute_groups: vec![],
                spans: vec![],
                metrics: vec![],
                events: vec![],
                entities: vec![],
            },
            refinements: Refinements {
                spans: vec![],
                metrics: vec![],
                events: vec![],
                entities: vec![],
            },
            dependencies: BTreeSet::new(),
        }
    }

    #[test]
    fn test_resolved_schema_every_variant_type_has_a_policy() {
        let schema =
            annotate_schema(serde_json::to_value(schema_for!(ResolvedTelemetrySchema)).unwrap());
        let issues = weaver_semconv::forward_compat::check_schema_variant_policies(&schema);
        assert!(issues.is_empty(), "{issues:#?}");
    }

    #[test]
    fn test_from_value_unsupported_major_rejected_before_deserialization() {
        let mut warnings = vec![];
        // Even with missing required fields and invalid types, unsupported major fails first.
        let err = ResolvedTelemetrySchema::from_value_with_strict(
            serde_json::json!({ "file_format": "resolved/3.0", "schema_url": 123 }),
            "resolved.yaml",
            false,
            &mut warnings,
        )
        .expect_err("resolved/3.0 must fail");
        assert!(
            err.contains("Unsupported file_format 'resolved/3.0'"),
            "{err}"
        );
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn test_from_value_supported_minor_rejects_unknown_fields_and_bad_annotations() {
        let with_unknown = serde_json::json!({
            "file_format": "resolved/2.0",
            "schema_url": "https://example.com/schemas/1.0.0",
            "attribute_catalog": [],
            "registry": {
                "attributes": [],
                "attribute_groups": [],
                "spans": [],
                "metrics": [],
                "events": [],
                "entities": []
            },
            "refinements": {
                "spans": [],
                "metrics": [],
                "events": [],
                "entities": []
            },
            "future_section": []
        });
        assert!(ResolvedTelemetrySchema::from_value_with_strict(
            with_unknown,
            "resolved.yaml",
            false,
            &mut vec![]
        )
        .is_err());

        let with_unknown_provenance_field = serde_json::json!({
            "file_format": "resolved/2.0",
            "schema_url": "https://example.com/schemas/1.0.0",
            "attribute_catalog": [{
                "key": "a",
                "type": "string",
                "brief": "b",
                "stability": "stable",
                "provenance": { "future": 1 }
            }],
            "registry": {
                "attributes": [0],
                "attribute_groups": [],
                "spans": [],
                "metrics": [],
                "events": [],
                "entities": []
            },
            "refinements": {
                "spans": [],
                "metrics": [],
                "events": [],
                "entities": []
            }
        });
        let err = ResolvedTelemetrySchema::from_value_with_strict(
            with_unknown_provenance_field,
            "resolved.yaml",
            false,
            &mut vec![],
        )
        .expect_err("unknown field in provenance must fail on supported minor");
        assert!(
            err.contains("attribute_catalog[0].provenance.future"),
            "{err}"
        );

        let with_bad_annotation = serde_json::json!({
            "file_format": "resolved/2.0",
            "schema_url": "https://example.com/schemas/1.0.0",
            "attribute_catalog": [{
                "key": "a",
                "type": "string",
                "brief": "b",
                "stability": "stable",
                "annotations": {
                    "dependency_resolution": { "exclude": "yes" }
                }
            }],
            "registry": {
                "attributes": [0],
                "attribute_groups": [],
                "spans": [],
                "metrics": [],
                "events": [],
                "entities": []
            },
            "refinements": {
                "spans": [],
                "metrics": [],
                "events": [],
                "entities": []
            }
        });
        let err = ResolvedTelemetrySchema::from_value_with_strict(
            with_bad_annotation,
            "resolved.yaml",
            false,
            &mut vec![],
        )
        .expect_err("invalid recognized annotation must fail on supported minor");
        assert!(err.contains("Invalid recognized annotation"), "{err}");
    }

    #[test]
    fn test_from_value_newer_minor_lenient_prunes_applies_fallbacks_and_warns() {
        let value = serde_json::json!({
            "file_format": "resolved/2.2",
            "schema_url": "https://example.com/schemas/1.0.0",
            "future_section": [1, 2],
            "attribute_catalog": [{
                "key": "a",
                "type": "string[][]",
                "brief": "b",
                "stability": "mature",
                "examples": {"future_examples": 1},
                "deprecated": {"reason": "split", "split_into": ["x"]},
                "provenance": {"future_prov": true},
                "annotations": {
                    "dependency_resolution": {"exclude": "yes", "future_flag": true},
                    "custom": {"ok": 1}
                },
                "future_attr": 1
            }],
            "registry": {
                "attributes": [0],
                "attribute_groups": [],
                "spans": [{
                    "type": "s",
                    "kind": "client",
                    "brief": "b",
                    "stability": "stable",
                    "name": {
                        "note": "n",
                        "templates": [
                            "{a}",
                            {"pattern": "{a}", "parts": [{"type": "future"}]},
                            {"future_template": 1}
                        ]
                    },
                    "attributes": [{"base": 0, "requirement_level": "sometimes", "future": 1}],
                    "entity_associations": [{"one_of": [{"type": "host"}, {"none_of": []}]}]
                }],
                "metrics": [],
                "events": [],
                "entities": []
            },
            "refinements": {
                "spans": [{
                    "id": "s.ref",
                    "type": "s",
                    "kind": "client",
                    "brief": "b",
                    "stability": "stable",
                    "name": {"note": "n"},
                    "future_refinement": true
                }],
                "metrics": [],
                "events": [],
                "entities": []
            }
        });
        let mut warnings = vec![];
        let schema = ResolvedTelemetrySchema::from_value_with_strict(
            value.clone(),
            "resolved.yaml",
            false,
            &mut warnings,
        )
        .expect("newer minor resolved schema loads leniently");

        assert_eq!(schema.attribute_catalog.len(), 1);
        assert_eq!(
            schema.attribute_catalog[0].common.stability,
            Stability::Development
        );
        assert_eq!(schema.registry.spans[0].name.templates.len(), 1);
        assert!(schema.registry.spans[0].entity_associations.is_empty());

        let mut details: Vec<(&str, &str)> = warnings
            .iter()
            .map(|e| match e {
                weaver_semconv::Error::IgnoredNewerFormatContent {
                    file_format,
                    detail,
                    ..
                } => (file_format.as_str(), detail.as_str()),
                other => panic!("unexpected warning: {other:?}"),
            })
            .collect();
        details.sort();
        assert_eq!(
            details,
            vec![
                (
                    "resolved/2.2",
                    "attribute_catalog[0].annotations.dependency_resolution.exclude: expected boolean"
                ),
                (
                    "resolved/2.2",
                    "attribute_catalog[0].annotations.dependency_resolution.future_flag: unknown annotation property"
                ),
                (
                    "resolved/2.2",
                    "attribute_catalog[0].deprecated.reason: \"split\" -> \"uncategorized\""
                ),
                ("resolved/2.2", "attribute_catalog[0].deprecated.split_into"),
                (
                    "resolved/2.2",
                    "attribute_catalog[0].examples: dropped unknown variant"
                ),
                ("resolved/2.2", "attribute_catalog[0].future_attr"),
                ("resolved/2.2", "attribute_catalog[0].provenance.future_prov"),
                (
                    "resolved/2.2",
                    "attribute_catalog[0].stability: \"mature\" -> \"development\""
                ),
                (
                    "resolved/2.2",
                    "attribute_catalog[0].type: \"string[][]\" -> \"any\""
                ),
                ("resolved/2.2", "future_section"),
                ("resolved/2.2", "refinements.spans[0].future_refinement"),
                ("resolved/2.2", "registry.spans[0].attributes[0].future"),
                (
                    "resolved/2.2",
                    "registry.spans[0].attributes[0].requirement_level: \"sometimes\" -> \"opt_in\""
                ),
                (
                    "resolved/2.2",
                    "registry.spans[0].entity_associations: dropped, unknown variant at registry.spans[0].entity_associations[0].one_of[1]"
                ),
                (
                    "resolved/2.2",
                    "registry.spans[0].name.templates[1]: dropped, unknown variant at registry.spans[0].name.templates[1].parts[0]"
                ),
                (
                    "resolved/2.2",
                    "registry.spans[0].name.templates[2]: dropped unknown variant"
                ),
            ]
        );

        // Strict mode rejects the same newer minor payload.
        let mut strict_warnings = vec![];
        assert!(ResolvedTelemetrySchema::from_value_with_strict(
            value,
            "resolved.yaml",
            true,
            &mut strict_warnings
        )
        .is_err());
        assert!(strict_warnings.is_empty());
    }

    #[test]
    fn test_from_value_newer_minor_still_fails_on_closed_enums_and_invalid_content() {
        for invalid in [
            // Closed enum: metric instrument
            serde_json::json!({
                "file_format": "resolved/2.1",
                "schema_url": "https://example.com/schemas/1.0.0",
                "attribute_catalog": [],
                "registry": {
                    "attributes": [],
                    "attribute_groups": [],
                    "spans": [],
                    "metrics": [{
                        "name": "m",
                        "instrument": "future_instrument",
                        "unit": "1",
                        "brief": "b",
                        "stability": "stable"
                    }],
                    "events": [],
                    "entities": []
                },
                "refinements": {"spans": [], "metrics": [], "events": [], "entities": []}
            }),
            // Closed enum: span kind
            serde_json::json!({
                "file_format": "resolved/2.1",
                "schema_url": "https://example.com/schemas/1.0.0",
                "attribute_catalog": [],
                "registry": {
                    "attributes": [],
                    "attribute_groups": [],
                    "spans": [{
                        "type": "s",
                        "kind": "future_kind",
                        "name": {"note": "n"},
                        "brief": "b",
                        "stability": "stable"
                    }],
                    "metrics": [],
                    "events": [],
                    "entities": []
                },
                "refinements": {"spans": [], "metrics": [], "events": [], "entities": []}
            }),
            // Invalid known content: missing required field `brief`
            serde_json::json!({
                "file_format": "resolved/2.1",
                "schema_url": "https://example.com/schemas/1.0.0",
                "attribute_catalog": [{
                    "key": "a",
                    "type": "string",
                    "stability": "stable"
                }],
                "registry": {
                    "attributes": [0],
                    "attribute_groups": [],
                    "spans": [],
                    "metrics": [],
                    "events": [],
                    "entities": []
                },
                "refinements": {"spans": [], "metrics": [], "events": [], "entities": []}
            }),
        ] {
            let mut warnings = vec![];
            assert!(
                ResolvedTelemetrySchema::from_value_with_strict(
                    invalid.clone(),
                    "resolved.yaml",
                    false,
                    &mut warnings
                )
                .is_err(),
                "expected failure for {invalid}"
            );
            assert!(warnings.is_empty(), "{warnings:?}");
        }
    }

    #[test]
    fn test_resolved_schema_serializer_omits_empty_optionals_and_writes_defaults() {
        fn check_node(val: &Value, node_schema: &Value, root: &Value, path: &str) {
            let resolved_schema = if let Some(r) = node_schema.get("$ref").and_then(Value::as_str) {
                r.strip_prefix('#')
                    .and_then(|ptr| root.pointer(ptr))
                    .unwrap_or(node_schema)
            } else {
                node_schema
            };
            match val {
                Value::Object(map) => {
                    let Some(props) = resolved_schema.get("properties").and_then(Value::as_object)
                    else {
                        return;
                    };
                    let required: std::collections::HashSet<&str> = resolved_schema
                        .get("required")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();

                    for (key, child_val) in map {
                        let child_path = if path.is_empty() {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        let has_default =
                            props.get(key).is_some_and(|s| s.get("default").is_some());
                        if !required.contains(key.as_str()) && !has_default {
                            assert!(
                                !child_val.is_null()
                                    && !child_val.as_array().is_some_and(Vec::is_empty)
                                    && !child_val
                                        .as_object()
                                        .is_some_and(serde_json::Map::is_empty),
                                "optional property `{child_path}` serialized as null/empty: {child_val}"
                            );
                        }
                        if let Some(child_schema) = props.get(key) {
                            check_node(child_val, child_schema, root, &child_path);
                        }
                    }
                    for (key, prop_schema) in props {
                        if prop_schema.get("default").is_some() {
                            assert!(
                                map.contains_key(key),
                                "property `{path}.{key}` has a documented default in schema but was omitted"
                            );
                        }
                    }
                }
                Value::Array(items) => {
                    if let Some(item_schema) = resolved_schema.get("items") {
                        for (i, item) in items.iter().enumerate() {
                            check_node(item, item_schema, root, &format!("{path}[{i}]"));
                        }
                    }
                }
                _ => {}
            }
        }

        // Construct a minimal resolved schema with default/empty optional fields across all
        // major object types and verify serialization against the generated JSON schema.
        let input = serde_json::json!({
            "file_format": V2_RESOLVED_FILE_FORMAT,
            "schema_url": "https://example.com/schemas/1.0.0",
            "attribute_catalog": [{
                "key": "a",
                "type": "string",
                "brief": "b",
                "stability": "stable"
            }],
            "registry": {
                "attributes": [0],
                "attribute_groups": [{
                    "id": "g",
                    "attributes": [{"base": 0, "requirement_level": "required"}],
                    "brief": "b",
                    "stability": "stable"
                }],
                "spans": [{
                    "type": "s",
                    "kind": "internal",
                    "name": {"note": "n"},
                    "brief": "b",
                    "stability": "stable"
                }],
                "metrics": [{
                    "name": "m",
                    "instrument": "counter",
                    "unit": "1",
                    "brief": "b",
                    "stability": "stable"
                }],
                "events": [{
                    "name": "e",
                    "brief": "b",
                    "stability": "stable"
                }],
                "entities": [{
                    "type": "ent",
                    "identity": [0],
                    "brief": "b",
                    "stability": "stable"
                }]
            },
            "refinements": {
                "spans": [],
                "metrics": [],
                "events": [],
                "entities": []
            }
        });
        let mut warnings = vec![];
        let resolved = ResolvedTelemetrySchema::from_value_with_strict(
            input,
            "resolved.yaml",
            true,
            &mut warnings,
        )
        .expect("minimal resolved schema loads");
        assert!(warnings.is_empty(), "{warnings:?}");

        let serialized = serde_json::to_value(&resolved).expect("serialize resolved schema");
        let schema = serde_json::to_value(schema_for!(ResolvedTelemetrySchema))
            .expect("serialize resolved JSON schema");

        check_node(&serialized, &schema, &schema, "");
    }
}
