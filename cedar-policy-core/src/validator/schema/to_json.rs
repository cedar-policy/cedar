/*
 * Copyright Cedar Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{
    ast::{EntityType, EntityUID, Id, InternalName, Name, UnreservedId},
    est::Annotations,
    validator::{
        json_schema,
        types::{Attributes, BoolType, EntityKind, OpenTag, RecordId, SharedRecords, Type},
        RawName, ValidatorActionId, ValidatorEntityType, ValidatorEntityTypeKind, ValidatorSchema,
    },
};
use itertools::Itertools;
use smol_str::{SmolStr, ToSmolStr};

/// Writes the shared records of a schema (see [`SharedRecords`]) once, as
/// common types `_S0`, `_S1`, ... in the empty namespace. The
/// generated names are new (see [`Self::fresh_name`]), so an unqualified
/// reference to one from any namespace resolves to the generated common type.
struct JsonTypeWriter<'a> {
    shared: SharedRecords<'a>,
    /// The Cedar syntax can't refer to a common type in an entity shape.
    shapes_by_ref: bool,
    taken: HashSet<SmolStr>,
    names: HashMap<(RecordId<'a>, OpenTag), json_schema::CommonTypeId>,
    common_types: BTreeMap<json_schema::CommonTypeId, json_schema::CommonType<RawName>>,
    next_name: usize,
}

impl<'a> JsonTypeWriter<'a> {
    fn for_schema(schema: &'a ValidatorSchema, shapes_by_ref: bool) -> Self {
        let components = |name: &InternalName| {
            name.namespace_components()
                .chain(std::iter::once(name.basename()))
                .map(|id| id.to_smolstr())
                .collect::<Vec<_>>()
        };
        let taken = schema
            .entity_types
            .keys()
            .flat_map(|ety| components(ety.as_ref().as_ref()))
            .chain(
                schema
                    .action_ids
                    .keys()
                    .flat_map(|uid| components(uid.entity_type().as_ref().as_ref())),
            )
            .collect();
        Self {
            shared: SharedRecords::of_schema(schema, shapes_by_ref, true),
            shapes_by_ref,
            taken,
            names: HashMap::new(),
            common_types: BTreeMap::new(),
            next_name: 0,
        }
    }

    /// Returns the next name `_S<n>` that is not a namespace component
    /// or an entity basename in the schema. Otherwise a namespace that declares
    /// such an entity would shadow the common type for references inside it.
    fn fresh_name(&mut self) -> json_schema::CommonTypeId {
        loop {
            let name = format!("_S{}", self.next_name);
            self.next_name += 1;
            if !self.taken.contains(name.as_str()) {
                return json_schema::CommonTypeId::unchecked(UnreservedId(Id::new_unchecked(name)));
            }
        }
    }

    /// Converts `ty`, writing the shared records inside it as common types.
    fn write_type(&mut self, ty: &'a Type) -> Result<json_schema::Type<RawName>, String> {
        let mk_type = |variant| {
            Ok(json_schema::Type::Type {
                ty: variant,
                loc: None,
            })
        };
        match ty {
            Type::Bool(BoolType::AnyBool) => mk_type(json_schema::TypeVariant::Boolean),
            Type::Long => mk_type(json_schema::TypeVariant::Long),
            Type::String => mk_type(json_schema::TypeVariant::String),
            Type::Set { element_type } => {
                let element = match element_type {
                    Some(et) => self.write_type(et)?,
                    None => return Err("Set with unknown element type not supported".to_string()),
                };
                mk_type(json_schema::TypeVariant::Set {
                    element: Box::new(element),
                })
            }
            Type::Record {
                attrs,
                open_attributes,
            } => self.write_record_type(attrs, *open_attributes),
            Type::Entity(EntityKind::Entity(lub)) => {
                if let Some(entity_type) = lub.get_single_entity() {
                    mk_type(json_schema::TypeVariant::EntityOrCommon {
                        type_name: RawName::from_name(entity_type.as_ref().as_ref().clone()),
                    })
                } else {
                    Err("Entity LUB with multiple types not supported".to_string())
                }
            }
            Type::ExtensionType { name } => Ok(json_schema::Type::Type {
                ty: json_schema::TypeVariant::Extension {
                    name: name.basename(),
                },
                loc: None,
            }),
            _ => Err("Unsupported type for conversion".to_string()),
        }
    }

    /// Converts a record type: a reference to a common type if the record is
    /// shared, otherwise the record in place. The common type is defined on
    /// the first use.
    fn write_record_type(
        &mut self,
        attrs: &'a Attributes,
        open_attributes: OpenTag,
    ) -> Result<json_schema::Type<RawName>, String> {
        if !self.shared.is_shared(attrs) {
            return Ok(json_schema::Type::Type {
                ty: json_schema::TypeVariant::Record(self.write_record(attrs, open_attributes)?),
                loc: None,
            });
        }
        let key = (attrs.id(), open_attributes);
        let name = if let Some(name) = self.names.get(&key) {
            name.clone()
        } else {
            let record = self.write_record(attrs, open_attributes)?;
            let name = self.fresh_name();
            self.common_types.insert(
                name.clone(),
                json_schema::CommonType {
                    ty: json_schema::Type::Type {
                        ty: json_schema::TypeVariant::Record(record),
                        loc: None,
                    },
                    annotations: Annotations::new(),
                    loc: None,
                },
            );
            self.names.insert(key, name.clone());
            name
        };
        Ok(json_schema::Type::CommonTypeRef {
            type_name: RawName::new_from_unreserved(name.into(), None),
            loc: None,
        })
    }

    /// Converts the attributes of a record in place.
    fn write_record(
        &mut self,
        attrs: &'a Attributes,
        open_attributes: OpenTag,
    ) -> Result<json_schema::RecordType<RawName>, String> {
        let attributes = attrs
            .iter()
            .map(|(name, attr_type)| {
                Ok((
                    name.clone(),
                    json_schema::TypeOfAttribute {
                        ty: self.write_type(&attr_type.attr_type)?,
                        required: attr_type.is_required,
                        annotations: Annotations::new(),
                        #[cfg(feature = "extended-schema")]
                        loc: None,
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        Ok(json_schema::RecordType {
            attributes,
            additional_attributes: open_attributes == OpenTag::OpenAttributes,
        })
    }
}

impl ValidatorSchema {
    /// Converts a `ValidatorSchema` into a `json_schema::Fragment`.
    /// Roundtripping through this function gives a semantically equivalent
    /// schema but will lose formatting, annotations, and common type
    /// definitions. It will also inline the transitive closure of the entity
    /// hierarchy for each entity type and action.
    ///
    /// A record type used at two or more places is written once, as a common
    /// type `_S0`, `_S1`, ... in the empty namespace. Two
    /// outputs therefore can't be passed together to
    /// [`ValidatorSchema::from_schema_fragments`], which rejects the duplicate
    /// common types; linking them is fine.
    pub fn to_json_schema(&self) -> Result<json_schema::Fragment<RawName>, String> {
        self.to_json_schema_with(true)
    }

    fn to_json_schema_with(
        &self,
        shapes_by_ref: bool,
    ) -> Result<json_schema::Fragment<RawName>, String> {
        let mut namespaces = HashMap::new();
        let mut writer = JsonTypeWriter::for_schema(self, shapes_by_ref);

        let mut entity_ancestors = self.entity_ancestors();
        // Sorted, so that the generated names are deterministic.
        for (entity_type, validator_entity_type) in
            self.entity_types.iter().sorted_by_key(|(ety, _)| *ety)
        {
            if let Some(ancestors) = entity_ancestors.remove(entity_type) {
                let namespace = entity_type.as_ref().as_ref().path.clone();
                let entity_name = entity_type.as_ref().basename();
                let json_entity_type =
                    validator_entity_type.to_json_entity_type(ancestors, &mut writer)?;
                let (entity_types, _) = namespaces
                    .entry(namespace)
                    .or_insert_with(|| (BTreeMap::new(), BTreeMap::new()));
                entity_types.insert(entity_name, json_entity_type);
            }
        }

        for (action_uid, validator_action_id) in
            self.action_ids.iter().sorted_by_key(|(uid, _)| *uid)
        {
            if let Some(action) = self.actions.get(action_uid) {
                let namespace = action_uid.entity_type().as_ref().as_ref().path.clone();
                let action_name = action_uid.eid().as_ref().to_smolstr();
                let json_action_type = validator_action_id
                    .to_json_action_type(action.ancestors().cloned().collect(), &mut writer)?;

                let (_, action_types) = namespaces
                    .entry(namespace)
                    .or_insert_with(|| (BTreeMap::new(), BTreeMap::new()));
                action_types.insert(action_name, json_action_type);
            }
        }

        if !writer.common_types.is_empty() {
            namespaces
                .entry(std::sync::Arc::new(Vec::new()))
                .or_insert_with(|| (BTreeMap::new(), BTreeMap::new()));
        }
        let mut common_types = writer.common_types;
        let mut namespace_definitions = BTreeMap::new();
        for (namespace, (entity_types, action_types)) in namespaces {
            let namespace = {
                let mut namespace = namespace.as_ref().clone();
                if let Some(id) = namespace.pop() {
                    Some(
                        Name::try_from(InternalName::new(id, namespace, None))
                            .map_err(|e| e.to_string())?,
                    )
                } else {
                    None
                }
            };
            let namespace_def = json_schema::NamespaceDefinition {
                common_types: if namespace.is_none() {
                    std::mem::take(&mut common_types)
                } else {
                    BTreeMap::new()
                },
                entity_types,
                actions: action_types,
                annotations: Annotations::new(),
                #[cfg(feature = "extended-schema")]
                loc: None,
            };
            namespace_definitions.insert(namespace, namespace_def);
        }

        Ok(json_schema::Fragment(namespace_definitions))
    }

    /// Converts a `ValidatorSchema` into a Cedar schema string.
    /// This first converts to JSON schema format and then to Cedar syntax.
    pub fn to_cedar_schema(&self) -> Result<String, String> {
        let fragment = self.to_json_schema_with(false)?;
        fragment.to_cedarschema().map_err(|e| e.to_string())
    }

    fn entity_ancestors(&self) -> HashMap<EntityType, HashSet<EntityType>> {
        self.entity_types
            .keys()
            .map(|ety| {
                let ancestors = self
                    .entity_types
                    .iter()
                    .filter(|(_, parent_vety)| parent_vety.descendants.contains(ety))
                    .map(|(parent_ety, _)| parent_ety.clone())
                    .collect();
                (ety.clone(), ancestors)
            })
            .collect()
    }
}

impl ValidatorActionId {
    fn to_json_action_type<'a>(
        &'a self,
        ancestors: HashSet<EntityUID>,
        writer: &mut JsonTypeWriter<'a>,
    ) -> Result<json_schema::ActionType<RawName>, String> {
        // Convert ancestors to member_of (JSON schema format)
        let member_of: Option<Vec<json_schema::ActionEntityUID<RawName>>> = if ancestors.is_empty()
        {
            None
        } else {
            // Sort for deterministic output
            Some(
                ancestors
                    .into_iter()
                    .sorted()
                    .map(|action_uid| json_schema::ActionEntityUID {
                        ty: Some(RawName::from_name(
                            action_uid.entity_type().as_ref().as_ref().clone(),
                        )),
                        id: action_uid.eid().as_ref().to_smolstr(),
                        #[cfg(feature = "extended-schema")]
                        loc: None,
                    })
                    .collect(),
            )
        };

        let applies_to = self
            .defined()
            .map(|defined| -> Result<_, String> {
                Ok(json_schema::ApplySpec {
                    resource_types: defined
                        .applies_to_resources()
                        .map(|et| RawName::from_name(et.as_ref().as_ref().clone()))
                        .sorted()
                        .collect(),
                    principal_types: defined
                        .applies_to_principals()
                        .map(|et| RawName::from_name(et.as_ref().as_ref().clone()))
                        .sorted()
                        .collect(),
                    context: json_schema::AttributesOrContext(
                        writer.write_type(defined.context_type())?,
                    ),
                })
            })
            .transpose()?;

        Ok(json_schema::ActionType {
            attributes: None,
            applies_to,
            member_of,
            external: self.is_external(),
            annotations: Annotations::new(),
            loc: self.loc.clone(),
            #[cfg(feature = "extended-schema")]
            defn_loc: None,
        })
    }
}

impl ValidatorEntityType {
    fn to_json_entity_type<'a>(
        &'a self,
        ancestors: HashSet<EntityType>,
        writer: &mut JsonTypeWriter<'a>,
    ) -> Result<json_schema::EntityType<RawName>, String> {
        // Both standard and external declarations carry their parents; an enum
        // entity type cannot have any, so it ignores this.
        let member_of_types: Vec<RawName> = ancestors
            .into_iter()
            .map(|entity_type| RawName::from_name(entity_type.as_ref().as_ref().clone()))
            .sorted()
            .collect();

        let kind = match &self.kind {
            ValidatorEntityTypeKind::Standard(std_type) => {
                json_schema::EntityTypeKind::Standard(json_schema::StandardEntityType {
                    member_of_types,
                    shape: json_schema::AttributesOrContext(if writer.shapes_by_ref {
                        writer.write_record_type(&self.attributes, std_type.open_attributes)?
                    } else {
                        json_schema::Type::Type {
                            ty: json_schema::TypeVariant::Record(
                                writer.write_record(&self.attributes, std_type.open_attributes)?,
                            ),
                            loc: None,
                        }
                    }),
                    tags: std_type
                        .tags
                        .as_ref()
                        .map(|ty| writer.write_type(ty))
                        .transpose()?,
                })
            }
            ValidatorEntityTypeKind::Enum(choices) => json_schema::EntityTypeKind::Enum {
                choices: choices.clone(),
            },
            // An external declaration has no shape and no tags, so it lowers to
            // a `Standard` kind carrying only its parents; `external` below is
            // what distinguishes it from a definition.
            ValidatorEntityTypeKind::External => {
                json_schema::EntityTypeKind::Standard(json_schema::StandardEntityType {
                    member_of_types,
                    shape: json_schema::AttributesOrContext::default(),
                    tags: None,
                })
            }
        };

        Ok(json_schema::EntityType {
            kind,
            external: self.is_external(),
            annotations: Annotations::new(),
            loc: self.loc.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::extensions::Extensions;
    use crate::validator::{Linker, SchemaError, ValidatorSchema, ValidatorSchemaFragment};
    use cool_asserts::assert_matches;

    fn parse(src: &str) -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(src, Extensions::all_available())
            .unwrap()
            .0
    }

    /// `T0 = {a: Long}` and `Ti = {a: T(i-1), b: T(i-1)}`.
    fn shared_schema_src(n: usize, extra: &str) -> String {
        let mut src = "type T0 = { a: Long };\n".to_string();
        for i in 1..=n {
            src += &format!("type T{i} = {{ a: T{p}, b: T{p} }};\n", p = i - 1);
        }
        src += &format!(
            "entity E {{ x: T{n} }};\n\
             action act appliesTo {{ principal: E, resource: E, context: {{ c: T{n} }} }};\n{extra}"
        );
        src
    }

    fn assert_roundtrips(schema: &ValidatorSchema) {
        let json = serde_json::to_string(&schema.to_json_schema().unwrap()).unwrap();
        assert_eq!(
            &ValidatorSchema::from_json_str(&json, Extensions::all_available()).unwrap(),
            schema
        );
        let cedar = schema.to_cedar_schema().unwrap();
        let from_cedar = parse(&cedar);
        assert_eq!(&from_cedar, schema);
        assert_eq!(from_cedar.to_cedar_schema().unwrap(), cedar);
    }

    #[test]
    fn shared_records_become_common_types() {
        let n = 40;
        let schema = parse(&shared_schema_src(n, ""));
        let fragment = schema.to_json_schema().unwrap();
        assert_eq!(fragment.0[&None].common_types.len(), n + 1);
        let json = serde_json::to_string(&fragment).unwrap();
        assert!(json.len() < 200 * n, "{} bytes", json.len());
        assert_roundtrips(&schema);
    }

    #[test]
    fn shared_context_is_written_once() {
        let (k, w) = (50, 50);
        let mut src = "entity E;\ntype Ctx = {\n".to_string();
        for i in 0..w {
            src += &format!("  f{i}: {{ x: Long, y: String }},\n");
        }
        src += "};\naction ";
        src += &(0..k)
            .map(|i| format!("a{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        src += " appliesTo { principal: E, resource: E, context: Ctx };\n";
        let schema = parse(&src);
        let fragment = schema.to_json_schema().unwrap();
        // `Ctx`, with its fields written in place.
        assert_eq!(fragment.0[&None].common_types.len(), 1);
        let json = serde_json::to_string(&fragment).unwrap();
        assert!(json.len() < 100 * (k + w), "{} bytes", json.len());
        assert_roundtrips(&schema);
    }

    #[test]
    fn shared_shape_is_written_once_in_json() {
        let schema = ValidatorSchema::from_json_value(
            serde_json::json!({ "": {
                "commonTypes": {
                    "A": { "type": "Record", "attributes": {
                        "a": { "type": "Long" }, "b": { "type": "String" } } }
                },
                "entityTypes": {
                    "E": { "shape": { "type": "A" } },
                    "F": { "shape": { "type": "A" } },
                    "G": { "shape": { "type": "Record", "attributes": { "x": { "type": "A" } } } }
                },
                "actions": {}
            }}),
            Extensions::all_available(),
        )
        .unwrap();
        let json = serde_json::to_string(&schema.to_json_schema().unwrap()).unwrap();
        assert_eq!(json.matches(r#""a":{"type":"Long"}"#).count(), 1, "{json}");
        // The Cedar syntax can't refer to a common type in a shape, so each
        // entity has its own copy.
        let cedar = schema.to_cedar_schema().unwrap();
        assert_eq!(cedar.matches("a: __cedar::Long").count(), 3, "{cedar}");
        assert_roundtrips(&schema);
    }

    #[test]
    fn generated_names_avoid_declared_names() {
        let schema = parse(&shared_schema_src(
            1,
            "entity _S0; namespace _S1 { entity F; }",
        ));
        let names: Vec<String> = schema.to_json_schema().unwrap().0[&None]
            .common_types
            .keys()
            .map(|id| id.as_ref().to_string())
            .collect();
        assert_eq!(names, ["_S2", "_S3"]);
        assert_roundtrips(&schema);
    }

    #[test]
    fn outputs_link_but_do_not_merge() {
        let extensions = Extensions::all_available();
        let a = parse("namespace A { type T = { a: Long }; entity E { x: T, y: T }; }");
        let b = parse("namespace B { type T = { b: Long }; entity E { x: T, y: T }; }");
        let fragment = |s: &ValidatorSchema| {
            ValidatorSchemaFragment::from_schema_fragment(s.to_json_schema().unwrap()).unwrap()
        };
        assert_matches!(
            ValidatorSchema::from_schema_fragments([fragment(&a), fragment(&b)], extensions),
            Err(SchemaError::DuplicateCommonType(_))
        );
        let reparse = |s: &ValidatorSchema| {
            ValidatorSchema::from_schema_fragments([fragment(s)], extensions).unwrap()
        };
        assert!(Linker::new([reparse(&a), reparse(&b)], extensions)
            .link()
            .is_ok());
    }

    #[test]
    fn test_to_json_schema_basic() {
        let schema = ValidatorSchema::empty();
        let fragment = schema.to_json_schema().unwrap();
        assert_eq!(fragment.0.len(), 0);
    }

    #[test]
    fn test_roundtrip_schemas() {
        insta::glob!(
            "../../../../cedar-policy/src/ffi/test_schemas/",
            "*.cedarschema",
            |path| {
                let cedar_schema = std::fs::read_to_string(path).unwrap();

                // Parse the original Cedar schema and then convert back to a cedar
                // schema, which goes JSON, testing the logic in this file.
                let (original_schema, _) = ValidatorSchema::from_cedarschema_str(
                    &cedar_schema,
                    &Extensions::all_available(),
                )
                .expect("Failed to parse original Cedar schema");
                let roundtrip_result = original_schema
                    .to_cedar_schema()
                    .expect("Failed to convert schema to Cedar format");

                // Parse again to assert that the roundtripped schema is equivalent.
                let (roundtrip_schema, _) = ValidatorSchema::from_cedarschema_str(
                    &roundtrip_result,
                    &Extensions::all_available(),
                )
                .expect("Failed to parse roundtrip Cedar schema");
                similar_asserts::assert_eq!(roundtrip_schema, original_schema);

                // Snapshot the middle cedar schema text so we can check that it
                // looks reasonable to a human.
                insta::assert_snapshot!(roundtrip_result);
            }
        );
    }
}
