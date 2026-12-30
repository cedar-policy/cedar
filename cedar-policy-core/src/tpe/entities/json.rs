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

//! The JSON format for partial entities and request contexts.
//!
//! The concrete entity JSON format, where an attribute, tag, or context field
//! may be given an in-band marker `{ "__extn": { "fn": "partial", "arg": <state> } }`
//! in place of its value. `partial` is not an extension function, so concrete
//! data can only contain a marker where the declared type is a record with an
//! `__extn` attribute. A marker there is rejected as ambiguous.

use super::{PartialEntities, PartialEntity};
use crate::ast::EntityUID;
use crate::entities::conformance::err::EntitySchemaConformanceError;
use crate::entities::json::err::{JsonDeserializationErrorContext, JsonSerializationError};
use crate::entities::json::{CedarValueJson, ValueParser};
use crate::entities::{EntityUidJson, SchemaType};
use crate::evaluator::RestrictedEvaluator;
use crate::extensions::Extensions;
use crate::jsonvalue::JsonValueWithNoDuplicateKeys;
use crate::tpe::err::{
    AmbiguousMarkerError, ContextNotValidError, EntitiesError, EntityValidationError,
    JsonDeserializationError, MalformedMarkerError, UnexpectedActionError,
};
use crate::tpe::value::{AttrState, PartialRecord};
use crate::validator::request_validation_errors::UndeclaredActionError;
use crate::validator::{
    types::{Attributes, Type},
    CoreSchema, ValidatorSchema,
};
use itertools::Itertools;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use smol_str::SmolStr;
use std::collections::{BTreeMap, HashSet};

type JsonMap = BTreeMap<SmolStr, JsonValueWithNoDuplicateKeys>;

/// A single partial entity
///
/// The same JSON format as a concrete entity, but any value may instead be a `partial` marker.
/// Unlike for a concrete entity, the tags are open by default: a tag that `tags` does not list is
/// unknown rather than absent.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct EntityJson {
    /// UID of the entity, specified in any form accepted by `EntityUidJson`
    uid: EntityUidJson,
    /// Attribute values: concrete JSON values or `partial` markers. Duplicate keys are rejected at
    /// every level. A missing or `null` `attrs` is the same as `{}`.
    #[serde_as(as = "serde_with::DefaultOnNull<serde_with::MapPreventDuplicates<_, _>>")]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attrs: JsonMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Parents of the entity, specified in any form accepted by `EntityUidJson`
    parents: Option<Vec<EntityUidJson>>,
    /// Tag values, as for `attrs`. A missing or `null` `tags` is the same as `{}`: every tag is
    /// unknown.
    #[serde_as(as = "serde_with::DefaultOnNull<serde_with::MapPreventDuplicates<_, _>>")]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tags: JsonMap,
}

fn partial_record_to_json(rec: &PartialRecord, at: Position<'_>) -> Result<JsonMap, EntitiesError> {
    Ok(partial_record_to_json_inner(rec, at)?
        .into_iter()
        .map(|(k, v)| (SmolStr::from(k), v.into()))
        .collect())
}

fn partial_record_to_json_inner(
    rec: &PartialRecord,
    at: Position<'_>,
) -> Result<serde_json::Map<String, serde_json::Value>, EntitiesError> {
    let mut values = serde_json::Map::new();
    for (key, state) in rec.attrs() {
        let value = match state {
            AttrState::Value(v) => serde_json::to_value(CedarValueJson::from_value(v.clone())?)
                .map_err(JsonSerializationError::from)?,
            // Applying the schema fills in a required attribute as present, so leave it implicit.
            AttrState::Present if at.is_required(key) => continue,
            AttrState::Present => partial_marker("present"),
            AttrState::Absent => partial_marker("absent"),
            AttrState::Unknown => continue,
            AttrState::PartialRecord(inner) => {
                let at = match at.attr_ty(key) {
                    Some(Type::Record { attrs, .. }) => at.nested(attrs),
                    _ => at,
                };
                serde_json::Value::Object(partial_record_to_json_inner(inner, at)?)
            }
        };
        // Don't write what the parser would reject as an ambiguous marker.
        if is_extn_record(at.attr_ty(key)) && parse_marker(&value).is_some() {
            return Err(AmbiguousMarkerError { attr: key.clone() }.into());
        }
        values.insert(key.to_string(), value);
    }
    Ok(values)
}

impl PartialEntity {
    /// Serialize to the [`EntityJson`] form that [`parse_ejson`] reads
    fn to_ejson(&self, schema: &ValidatorSchema) -> Result<EntityJson, EntitiesError> {
        let vet = schema
            .get_entity_type(self.uid.entity_type())
            .ok_or_else(|| {
                EntityValidationError::from(EntitySchemaConformanceError::unexpected_entity_type(
                    &CoreSchema::new(schema),
                    self.uid.clone(),
                ))
            })?;
        let attrs = partial_record_to_json(
            &self.attrs,
            Position::Attrs {
                uid: &self.uid,
                tys: vet.attributes(),
            },
        )?;
        let tags = partial_record_to_json(
            &self.tags,
            Position::Tags {
                uid: &self.uid,
                ty: vet.tag_type(),
            },
        )?;
        Ok(EntityJson {
            uid: EntityUidJson::from(&self.uid),
            attrs,
            parents: self.ancestors.as_ref().map(|ancestors| {
                // Sort for a deterministic encoding; `ancestors` is a `HashSet`.
                ancestors.iter().sorted().map(EntityUidJson::from).collect()
            }),
            tags,
        })
    }
}

impl PartialEntities {
    /// Serialize partial entities to JSON, according to `schema`
    pub fn to_json_value(
        &self,
        schema: &ValidatorSchema,
    ) -> Result<serde_json::Value, EntitiesError> {
        let mut entities: Vec<&PartialEntity> =
            self.entities().filter(|e| !e.uid().is_action()).collect();
        entities.sort_by(|a, b| a.uid().cmp(b.uid()));
        let ejsons = entities
            .into_iter()
            .map(|e| e.to_ejson(schema))
            .collect::<Result<Vec<_>, EntitiesError>>()?;
        serde_json::to_value(ejsons)
            .map_err(JsonSerializationError::from)
            .map_err(Into::into)
    }

    /// Parse partial entities from a JSON value
    pub fn from_json_value(
        value: serde_json::Value,
        schema: &ValidatorSchema,
    ) -> Result<Self, EntitiesError> {
        Self::from_ejsons(
            serde_json::from_value(value)
                .map_err(|e| JsonDeserializationError::Concrete(e.into()))?,
            schema,
        )
    }

    /// Parse partial entities from a JSON string
    pub fn from_json_str(json: &str, schema: &ValidatorSchema) -> Result<Self, EntitiesError> {
        Self::from_ejsons(
            serde_json::from_str(json).map_err(|e| JsonDeserializationError::Concrete(e.into()))?,
            schema,
        )
    }

    fn from_ejsons(
        entities: Vec<EntityJson>,
        schema: &ValidatorSchema,
    ) -> Result<Self, EntitiesError> {
        let parsed = entities
            .into_iter()
            .map(|e| parse_ejson(e, schema))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_entities_map(Self::collect_unique(parsed.into_iter())?, schema, true)
    }
}

/// Parse an [`EntityJson`] into a [`PartialEntity`] closed against `schema`. The entity is not
/// validated.
pub(crate) fn parse_ejson(
    e: EntityJson,
    schema: &ValidatorSchema,
) -> Result<PartialEntity, JsonDeserializationError> {
    let uid = e
        .uid
        .into_euid(&|| JsonDeserializationErrorContext::EntityUid)?;
    if uid.is_action() {
        return Err(UnexpectedActionError { action: uid }.into());
    }

    let vet = schema.get_entity_type(uid.entity_type()).ok_or_else(|| {
        JsonDeserializationError::Concrete(
            EntitySchemaConformanceError::unexpected_entity_type(
                &CoreSchema::new(schema),
                uid.clone(),
            )
            .into(),
        )
    })?;
    let attrs = parse_partial_record(
        e.attrs,
        Position::Attrs {
            uid: &uid,
            tys: vet.attributes(),
        },
    )?;

    let ancestors = e
        .parents
        .map(|parents| {
            parents
                .into_iter()
                .map(|parent| {
                    parent
                        .into_euid(&|| JsonDeserializationErrorContext::EntityParents {
                            uid: uid.clone(),
                        })
                        .map_err(JsonDeserializationError::Concrete)
                })
                .collect::<Result<HashSet<_>, _>>()
        })
        .transpose()?;

    let tags = parse_partial_record(
        e.tags,
        Position::Tags {
            uid: &uid,
            ty: vet.tag_type(),
        },
    )?;

    let mut e = PartialEntity {
        uid,
        attrs,
        ancestors,
        tags,
    };
    e.close(schema);
    Ok(e)
}

/// Position of a partial record in the entity/context
///
/// Gives access to declared types of its keys and enables more precise errors
#[derive(Debug, Clone, Copy)]
enum Position<'a> {
    /// An entity's attributes, or the fields of a record nested in an attribute or a tag
    Attrs {
        uid: &'a EntityUID,
        tys: &'a Attributes,
    },
    /// The top level of an entity's tags.
    Tags {
        uid: &'a EntityUID,
        ty: Option<&'a Type>,
    },
    /// A request context, or the fields of a record nested in one
    Context { tys: &'a Attributes },
}

impl<'a> Position<'a> {
    fn attr_ty(&self, key: &str) -> Option<&'a Type> {
        match self {
            Position::Attrs { tys, .. } | Position::Context { tys } => {
                tys.get_attr(key).map(|at| at.attr_type.as_ref())
            }
            Position::Tags { ty, .. } => *ty,
        }
    }

    /// Is `key` a required attribute at this position?
    fn is_required(&self, key: &str) -> bool {
        match self {
            Position::Attrs { tys, .. } | Position::Context { tys } => {
                tys.get_attr(key).is_some_and(|at| at.is_required)
            }
            Position::Tags { .. } => false,
        }
    }

    fn nested(&self, tys: &'a Attributes) -> Self {
        match self {
            Position::Context { .. } => Position::Context { tys },
            Position::Attrs { uid, .. } | Position::Tags { uid, .. } => {
                Position::Attrs { uid, tys }
            }
        }
    }

    fn err_ctx(&self, attr: SmolStr) -> JsonDeserializationErrorContext {
        match self {
            Position::Attrs { uid, .. } | Position::Tags { uid, .. } => {
                JsonDeserializationErrorContext::EntityAttribute {
                    uid: (*uid).clone(),
                    attr,
                }
            }
            Position::Context { .. } => JsonDeserializationErrorContext::Context,
        }
    }

    fn undeclared(&self, key: SmolStr) -> JsonDeserializationError {
        match self {
            Position::Attrs { uid, .. } => JsonDeserializationError::Concrete(
                EntitySchemaConformanceError::unexpected_entity_attr((*uid).clone(), key).into(),
            ),
            Position::Tags { uid, .. } => JsonDeserializationError::Concrete(
                EntitySchemaConformanceError::unexpected_entity_tag((*uid).clone(), key).into(),
            ),
            Position::Context { .. } => ContextNotValidError {}.into(),
        }
    }
}

/// Is `ty` a record type with an `__extn` attribute
///
/// A `partial` marker there would be ambiguous, so parsing and serializing reject it
fn is_extn_record(ty: Option<&Type>) -> bool {
    matches!(ty, Some(Type::Record { attrs, .. }) if attrs.get_attr("__extn").is_some())
}

/// The extension function name reserved for `partial` markers
///
/// No extension function, built-in or (in the future) user-defined, may use this name, since the
/// concrete JSON parser would then read a marker as a call to that function. The test
/// `partial_marker_fn_is_reserved` checks this for the built-in extensions.
const PARTIAL_MARKER_FN: &str = "partial";

/// The `partial` marker stating `arg`
fn partial_marker(arg: &str) -> serde_json::Value {
    serde_json::json!({ "__extn": { "fn": PARTIAL_MARKER_FN, "arg": arg } })
}

/// The state `value` states if it is a `partial` marker, or `None` if it is not a marker
fn parse_marker(value: &serde_json::Value) -> Option<Result<AttrState, MalformedMarkerError>> {
    let escape = value.as_object().filter(|o| o.len() == 1)?.get("__extn")?;
    let escape = escape.as_object()?;
    if escape.get("fn")?.as_str()? != PARTIAL_MARKER_FN {
        return None;
    }
    // Without an `arg`, the concrete parser reads this as a record rather than an escape.
    let arg = escape.get("arg")?;
    Some(match arg.as_str() {
        Some("present") => Ok(AttrState::Present),
        Some("absent") => Ok(AttrState::Absent),
        Some("unknown") => Ok(AttrState::Unknown),
        _ => Err(MalformedMarkerError {}),
    })
}

fn parse_partial_record(
    values: JsonMap,
    at: Position<'_>,
) -> Result<PartialRecord, JsonDeserializationError> {
    parse_partial_record_inner(
        values.into_iter().map(|(k, v)| (k, v.into())),
        at,
        &RestrictedEvaluator::new(Extensions::all_available()),
        &ValueParser::new(Extensions::all_available()),
    )
}

/// Parse record values, any of which may be `partial` markers, into one [`PartialRecord`]
fn parse_partial_record_inner(
    values: impl IntoIterator<Item = (impl Into<SmolStr>, serde_json::Value)>,
    at: Position<'_>,
    eval: &RestrictedEvaluator<'_>,
    vparser: &ValueParser<'_>,
) -> Result<PartialRecord, JsonDeserializationError> {
    let mut out: BTreeMap<SmolStr, AttrState> = BTreeMap::new();

    for (key, value) in values {
        let key: SmolStr = key.into();
        let ty = at.attr_ty(&key).ok_or_else(|| at.undeclared(key.clone()))?;
        let state = if let Some(state) = parse_marker(&value) {
            if is_extn_record(Some(ty)) {
                return Err(AmbiguousMarkerError { attr: key }.into());
            }
            match state? {
                AttrState::Unknown => continue,
                state => state,
            }
        } else {
            match (ty, value) {
                // Parsed field by field into an open record, so omitted fields are filled in from
                // the schema, as at the top level.
                (
                    Type::Record {
                        attrs: field_tys, ..
                    },
                    serde_json::Value::Object(fields),
                ) => AttrState::PartialRecord(parse_partial_record_inner(
                    fields,
                    at.nested(field_tys),
                    eval,
                    vparser,
                )?),
                (_, value) => {
                    let schema_ty =
                        SchemaType::try_from(ty.clone()).map_err(|_| at.undeclared(key.clone()))?;
                    let expr =
                        vparser.val_into_restricted_expr(value, Some(&schema_ty), &|| {
                            at.err_ctx(key.clone())
                        })?;
                    AttrState::Value(eval.interpret(expr.as_borrowed())?)
                }
            }
        };
        out.insert(key, state);
    }
    Ok(out.into_iter().collect())
}

/// Serialize a request context for `action` to the JSON that [`parse_context_json`] reads
pub fn context_to_json(
    context: &PartialRecord,
    action: &EntityUID,
    schema: &ValidatorSchema,
) -> Result<serde_json::Value, EntitiesError> {
    let Some(Type::Record { attrs, .. }) = schema.context_type(action) else {
        return Err(UndeclaredActionError {
            action: std::sync::Arc::new(action.clone()),
        }
        .into());
    };
    Ok(serde_json::Value::Object(partial_record_to_json_inner(
        context,
        Position::Context { tys: attrs },
    )?))
}

/// Parse a request context
pub fn parse_context_json(
    context: serde_json::Value,
    action: &EntityUID,
    schema: &ValidatorSchema,
) -> Result<PartialRecord, JsonDeserializationError> {
    let Some(
        context_ty @ Type::Record {
            attrs: attr_tys, ..
        },
    ) = schema.context_type(action)
    else {
        return Err(UndeclaredActionError {
            action: std::sync::Arc::new(action.clone()),
        }
        .into());
    };
    let serde_json::Value::Object(map) = context else {
        // Defer to the concrete parser for consistent error messages
        let schema_ty =
            SchemaType::try_from(context_ty.clone()).map_err(|_| ContextNotValidError {})?;
        ValueParser::new(Extensions::all_available()).val_into_restricted_expr(
            context,
            Some(&schema_ty),
            &|| JsonDeserializationErrorContext::Context,
        )?;
        return Err(ContextNotValidError {}.into());
    };
    parse_partial_record_inner(
        map,
        Position::Context { tys: attr_tys },
        &RestrictedEvaluator::new(Extensions::all_available()),
        &ValueParser::new(Extensions::all_available()),
    )
}

#[cfg(test)]
mod partial_json_tests {
    use super::{parse_context_json, PartialEntities};
    use crate::ast::{EntityUID, Value};
    use crate::entities::conformance::err::EntitySchemaConformanceError;
    use crate::entities::json::err::JsonDeserializationError as ConcreteJsonDeserializationError;
    use crate::entities::{err::EntitiesError, Entities, EntityJsonParser, TCComputation};
    use crate::evaluator::EvaluationError;
    use crate::extensions::Extensions;
    use crate::tpe::entities::PartialEntity;
    use crate::tpe::err::{
        EntitiesConsistencyError, EntitiesError as TpeEntitiesError, EntityConsistencyError,
        JsonDeserializationError,
    };
    use crate::tpe::value::{AttrState, PartialRecord};
    use crate::validator::{CoreSchema, ValidatorSchema};
    use cool_asserts::assert_matches;
    use rstest::rstest;
    use serde_json::json;

    fn schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            r#"entity U { name: String, nick?: String, meta: { a: Long, b?: Long } } tags Long;
               entity NoTags { name: String };
               action a appliesTo {
                 principal: U, resource: U,
                 context: { level: Long, tag?: String, nested: { x: Long, y: Long }, s?: Set<Long> }
               };"#,
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    fn alice() -> EntityUID {
        r#"U::"alice""#.parse().unwrap()
    }

    fn action() -> EntityUID {
        r#"Action::"a""#.parse().unwrap()
    }

    fn marker(state: &str) -> serde_json::Value {
        json!({ "__extn": { "fn": "partial", "arg": state } })
    }

    fn parse(json: serde_json::Value) -> PartialEntities {
        PartialEntities::from_json_value(json, &schema()).unwrap()
    }

    /// Parse `json` with the concrete entity parser
    fn parse_concrete(json: serde_json::Value) -> Result<Entities, EntitiesError> {
        let schema = schema();
        let core = CoreSchema::new(&schema);
        EntityJsonParser::new(
            Some(&core),
            Extensions::all_available(),
            TCComputation::ComputeNow,
        )
        .from_json_value(json)
    }

    /// Duplicate attribute or tag keys are rejected, and `null` is the same as `{}`.
    #[rstest]
    #[case::attrs(r#""attrs": {"name": "a", "name": "b"}"#, false)]
    #[case::tags(r#""tags": {"t": 1, "t": 2}"#, false)]
    #[case::null(r#""attrs": null, "tags": null"#, true)]
    fn attr_and_tag_maps(#[case] fields: &str, #[case] ok: bool) {
        let json = format!(r#"[{{"uid": {{"type": "U", "id": "alice"}}, {fields}}}]"#);
        assert_eq!(PartialEntities::from_json_str(&json, &schema()).is_ok(), ok);
    }

    /// See [`PARTIAL_MARKER_FN`].
    #[test]
    fn partial_marker_fn_is_reserved() {
        let name: crate::ast::Name = super::PARTIAL_MARKER_FN.parse().unwrap();
        assert!(Extensions::all_available().func(&name).is_err());
    }

    /// A `present` marker inside a record-typed tag value survives a round trip, and the implied
    /// `present` of a required field in a tag value is not written.
    #[test]
    fn record_tag_value_round_trip() {
        let schema = ValidatorSchema::from_cedarschema_str(
            "entity R tags { a: Long, b?: Long };",
            Extensions::all_available(),
        )
        .unwrap()
        .0;
        let json = json!([{
            "uid": {"__entity": {"type":"R","id":"r"}},
            "tags": { "t": { "b": marker("present") } },
        }]);
        let parsed = PartialEntities::from_json_value(json.clone(), &schema).unwrap();
        assert_eq!(parsed.to_json_value(&schema).unwrap(), json);
    }

    #[test]
    fn json_round_trip() {
        // The required `name` is omitted: applying the schema fills it in as present, and it is
        // not written out.
        let json = json!([{
            "uid": {"__entity": {"type":"U","id":"alice"}},
            "attrs": { "nick": marker("absent"), "meta": {"a": 1, "b": 2} },
            "parents": [],
            "tags": {"t": 5, "u": marker("present")},
        }]);
        let parsed = parse(json.clone());
        let written = parsed.to_json_value(&schema()).unwrap();
        assert_eq!(written, json);
        assert_eq!(parsed.get(&alice()), parse(written).get(&alice()));
    }

    /// Attributes a concrete entity omits, including nested ones, are written as absent.
    #[test]
    fn concrete_json_round_trip() {
        let concrete = parse_concrete(json!([{
            "uid": {"type":"U","id":"alice"},
            "attrs": { "name": "Alice", "meta": {"a": 1} },
            "parents": [],
        }]))
        .unwrap();
        let partial = PartialEntities::from_concrete(concrete, &schema()).unwrap();
        let written = partial.to_json_value(&schema()).unwrap();
        insta::assert_snapshot!(serde_json::to_string_pretty(&written).unwrap(), @r#"
        [
          {
            "uid": {
              "__entity": {
                "type": "U",
                "id": "alice"
              }
            },
            "attrs": {
              "meta": {
                "a": 1,
                "b": {
                  "__extn": {
                    "fn": "partial",
                    "arg": "absent"
                  }
                }
              },
              "name": "Alice",
              "nick": {
                "__extn": {
                  "fn": "partial",
                  "arg": "absent"
                }
              }
            },
            "parents": []
          }
        ]
        "#);
        // An empty `tags` is not written. The JSON format has no closed tags, so the reparsed tags
        // are open, but list the same tags.
        let (orig, reparsed) = (partial.get(&alice()).unwrap(), parse(written));
        let reparsed = reparsed.get(&alice()).unwrap();
        assert_eq!(orig.attrs(), reparsed.attrs());
        assert_eq!(orig.ancestors(), reparsed.ancestors());
        assert!(orig.tags().attrs().eq(reparsed.tags().attrs()));
    }

    #[rstest]
    #[case::present("present", AttrState::Present)]
    #[case::absent("absent", AttrState::Absent)]
    #[case::unknown("unknown", AttrState::Unknown)]
    fn marker_parses(#[case] arg: &str, #[case] expected: AttrState) {
        let ents = parse(json!([{
            "uid": {"type":"U","id":"alice"},
            "attrs": {"nick": marker(arg), "meta": marker("present")},
            "tags": {"t": marker(arg)},
        }]));
        let attrs = ents.get_attrs(&alice()).unwrap();
        assert_eq!(attrs.attr("nick"), &expected);
        assert_eq!(attrs.attr("meta"), &AttrState::Present);
        // The omitted required `name` is filled in from the schema.
        assert_eq!(attrs.attr("name"), &AttrState::Present);
        assert_eq!(ents.get_tags(&alice()).unwrap().attr("t"), &expected);
    }

    /// A record value for a record-typed attribute is parsed field by field; a field it omits is
    /// filled in from the schema. Reparsing the serialized form gives the same fields.
    #[rstest]
    #[case::value_and_marker(
        json!({"a": 1, "b": marker("present")}),
        AttrState::Value(Value::from(1)),
        AttrState::Present
    )]
    #[case::only_marker(json!({"b": marker("absent")}), AttrState::Present, AttrState::Absent)]
    #[case::omitted_field(json!({"a": 1}), AttrState::Value(Value::from(1)), AttrState::Unknown)]
    fn nested_record_fields(
        #[case] meta: serde_json::Value,
        #[case] a: AttrState,
        #[case] b: AttrState,
    ) {
        let parsed = parse(json!([{
            "uid": {"type":"U","id":"alice"},
            "attrs": {"meta": meta},
        }]));
        let reparsed = parse(parsed.to_json_value(&schema()).unwrap());
        for ents in [parsed, reparsed] {
            assert_matches!(
                ents.get_attrs(&alice()).unwrap().attr("meta"),
                AttrState::PartialRecord(meta) => {
                    assert_eq!(meta.attr("a"), &a);
                    assert_eq!(meta.attr("b"), &b);
                }
            );
        }
    }

    #[test]
    fn concrete_parser_rejects_marker() {
        // `partial` is not an extension function, so the concrete parser rejects a marker.
        assert_matches!(
            parse_concrete(json!([{
                "uid": {"type":"U","id":"alice"},
                "attrs": {"name":"Alice", "nick": marker("absent"), "meta": {"a": 1}},
                "parents": [],
            }])),
            Err(EntitiesError::Deserialization(
                ConcreteJsonDeserializationError::EntityAttributeEvaluation(e)
            )) => {
                assert_eq!(e.attr_or_tag, "nick");
                assert_matches!(e.err, EvaluationError::FailedExtensionFunctionLookup(_));
            }
        );
    }

    #[rstest]
    #[case::satisfies_markers(json!({"name":"Alice","meta":{"a":1,"b":2}}), true)]
    #[case::nick_present(json!({"name":"Alice","nick":"Ali","meta":{"a":1,"b":2}}), false)]
    fn markers_consistency_with_concrete(
        #[case] concrete_attrs: serde_json::Value,
        #[case] consistent: bool,
    ) {
        let partial = parse(json!([{
            "uid": {"type":"U","id":"alice"},
            "attrs": {"name":"Alice", "nick": marker("absent"), "meta": marker("present")},
            "parents": [],
        }]));
        let concrete = parse_concrete(json!([{
            "uid": {"type":"U","id":"alice"},
            "attrs": concrete_attrs,
            "parents": [],
        }]))
        .unwrap();
        if consistent {
            partial
                .check_consistency(&concrete)
                .expect("concrete data satisfying the markers is consistent");
        } else {
            assert_matches!(
                partial.check_consistency(&concrete),
                Err(EntitiesConsistencyError::InconsistentEntity(
                    EntityConsistencyError::MismatchedAttribute(_)
                ))
            );
        }
    }

    #[test]
    fn tag_marker_on_declared_tag_type() {
        let ents = parse(json!([{
            "uid": {"type":"U","id":"alice"},
            "tags": {"anything": marker("absent")},
        }]));
        assert_eq!(
            ents.get_tags(&alice()).unwrap().attr("anything"),
            &AttrState::Absent
        );
    }

    #[test]
    fn tag_marker_without_declared_tags() {
        assert_matches!(
            PartialEntities::from_json_value(
                json!([{
                    "uid": {"type":"NoTags","id":"x"},
                    "tags": {"t": marker("absent")},
                }]),
                &schema(),
            ),
            Err(TpeEntitiesError::Deserialization(
                JsonDeserializationError::Concrete(
                    ConcreteJsonDeserializationError::EntitySchemaConformance(
                        EntitySchemaConformanceError::UnexpectedEntityTag(_)
                    )
                )
            ))
        );
    }

    #[test]
    fn context_json() {
        let ctx = parse_context_json(
            json!({
                "level": 5,
                "tag": marker("absent"),
                "nested": { "x": 1, "y": marker("present") },
            }),
            &action(),
            &schema(),
        )
        .expect("should parse");
        assert_eq!(ctx.attr("tag"), &AttrState::Absent);
        assert_matches!(ctx.attr("level"), AttrState::Value(_));
        assert_matches!(ctx.attr("nested"), AttrState::PartialRecord(inner) => {
            assert_eq!(inner.attr("x"), &AttrState::Value(Value::from(1)));
            assert_eq!(inner.attr("y"), &AttrState::Present);
        });
        assert_eq!(ctx.attr("s"), &AttrState::Unknown);

        assert_matches!(
            parse_context_json(
                json!({ "level": 5, "tag": "t", "nested": { "x": 1, "y": 2 } }),
                &action(),
                &schema()
            ),
            Ok(ctx) => assert_eq!(ctx.attr("tag"), &AttrState::Value(Value::from("t")))
        );
    }

    #[rstest]
    #[case::undeclared_field(
        json!({ "levle": 1 }),
        |e| assert_matches!(e, JsonDeserializationError::ContextNotValid(_))
    )]
    #[case::undeclared_field_marker(
        json!({ "levle": marker("absent") }),
        |e| assert_matches!(e, JsonDeserializationError::ContextNotValid(_))
    )]
    #[case::not_an_object(json!([]), |e| assert_matches!(e, JsonDeserializationError::Concrete(_)))]
    #[case::unrecognized_marker_state(
        json!({ "level": marker("maybe") }),
        |e| assert_matches!(e, JsonDeserializationError::MalformedMarker(_))
    )]
    // a marker only stands in for a whole attribute value, not a set element
    #[case::marker_in_set(
        json!({ "s": [1, marker("present")] }),
        |e| assert_matches!(
            e,
            JsonDeserializationError::RestrictedExprEvaluation(
                EvaluationError::FailedExtensionFunctionLookup(_)
            )
        )
    )]
    fn context_json_errors(
        #[case] json: serde_json::Value,
        #[case] check: fn(JsonDeserializationError),
    ) {
        assert_matches!(parse_context_json(json, &action(), &schema()), Err(e) => check(e));
    }

    #[test]
    fn context_json_undeclared_action() {
        assert_matches!(
            parse_context_json(json!({}), &r#"Action::"nope""#.parse().unwrap(), &schema()),
            Err(JsonDeserializationError::ContextUndeclaredAction(_))
        );
    }

    #[test]
    fn extn_record_without_arg_is_not_a_marker() {
        let schema = ValidatorSchema::from_cedarschema_str(
            r#"entity U;
               action a appliesTo { principal: U, resource: U, context: { r: { "__extn": { "fn": String } } } };"#,
            Extensions::all_available(),
        )
        .unwrap()
        .0;
        let ctx = parse_context_json(
            json!({ "r": { "__extn": { "fn": "partial" } } }),
            &r#"Action::"a""#.parse().unwrap(),
            &schema,
        )
        .unwrap();
        assert_matches!(ctx.attr("r"), AttrState::PartialRecord(r) => {
            assert_matches!(r.attr("__extn"), AttrState::PartialRecord(e) => {
                assert_eq!(e.attr("fn"), &AttrState::Value(Value::from("partial")));
            });
        });
    }

    /// Where the declared type is a record with an `__extn` attribute, a marker could also be a
    /// concrete record, so it is rejected both when parsing and when serializing.
    #[test]
    fn marker_at_record_with_extn_attr_is_ambiguous() {
        let schema = ValidatorSchema::from_cedarschema_str(
            r#"entity U { r?: { "__extn": { "fn": String, "arg": String } } };"#,
            Extensions::all_available(),
        )
        .unwrap()
        .0;
        let json = json!([{
            "uid": {"type":"U","id":"alice"},
            "attrs": { "r": marker("absent") },
            "parents": [],
        }]);
        assert_matches!(
            PartialEntities::from_json_value(json, &schema),
            Err(TpeEntitiesError::Deserialization(JsonDeserializationError::AmbiguousMarker(e))) => {
                insta::assert_snapshot!(e, @"the value of `r` cannot be distinguished from a `partial` marker");
            }
        );

        let r = AttrState::PartialRecord(PartialRecord::from_iter([(
            "__extn".into(),
            AttrState::Value(Value::record(
                [
                    ("fn", Value::from("partial")),
                    ("arg", Value::from("absent")),
                ],
                None,
            )),
        )]));
        let entity = PartialEntity::new(
            alice(),
            PartialRecord::from_iter([("r".into(), r)]),
            None,
            PartialRecord::unknown(),
            &schema,
        )
        .unwrap();
        let partial = PartialEntities::from_entities(std::iter::once(entity), &schema).unwrap();
        assert_matches!(
            partial.to_json_value(&schema),
            Err(TpeEntitiesError::AmbiguousMarker(e)) => {
                insta::assert_snapshot!(e, @"the value of `r` cannot be distinguished from a `partial` marker");
            }
        );

        let entity = PartialEntity::new(
            alice(),
            PartialRecord::from_iter([("r".into(), AttrState::Absent)]),
            None,
            PartialRecord::unknown(),
            &schema,
        )
        .unwrap();
        let partial = PartialEntities::from_entities(std::iter::once(entity), &schema).unwrap();
        assert_matches!(
            partial.to_json_value(&schema),
            Err(TpeEntitiesError::AmbiguousMarker(e)) => {
                insta::assert_snapshot!(e, @"the value of `r` cannot be distinguished from a `partial` marker");
            }
        );
    }
}
