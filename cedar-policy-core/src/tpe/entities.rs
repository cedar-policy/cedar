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

//! This module contains partial entities.

use crate::ast::Entity;
use crate::entities::conformance::err::{AttrOrTag, EntitySchemaConformanceError};
use crate::entities::conformance::{typecheck_value_against_schematype, TypecheckError};
use crate::entities::err::Duplicate;
use crate::entities::SchemaType;
use crate::entities::{Dereference, Entities, TCComputation};
use crate::tpe::err::{
    AncestorValidationError, EntitiesConsistencyError, EntitiesError, EntityConsistencyError,
    EntityPartialRecordTypeMismatchError, EntityValidationError, JsonDeserializationError,
    MismatchedActionAncestorsError, MismatchedAncestorError, MismatchedAttributeError,
    MismatchedTagError, MissingEntityError, PartialRecordTypeMismatchError, PartialTypecheckError,
    UnexpectedActionError, UnknownAttributeError, UnknownEntityError, UnknownTagError,
};
use crate::tpe::value::{AttrState, PartialRecord};
use crate::transitive_closure::{enforce_tc_and_dag, TcError};
use crate::validator::{CoreSchema, ValidatorSchema};
use crate::{
    ast::PartialValue,
    entities::{conformance::EntitySchemaConformanceChecker, Schema},
};
use crate::{
    ast::{EntityUID, Value},
    entities::{
        json::{err::JsonDeserializationErrorContext, ValueParser},
        EntityUidJson,
    },
    evaluator::RestrictedEvaluator,
    extensions::Extensions,
    jsonvalue::JsonValueWithNoDuplicateKeys,
};
use crate::{
    entities::{conformance::validate_euid, EntityTypeDescription},
    transitive_closure::{compute_tc, repair_tc, TCNode},
};
use itertools::Itertools;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use smol_str::SmolStr;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde_as]
#[serde(transparent)]
struct DeduplicatedMap {
    #[serde_as(as = "serde_with::MapPreventDuplicates<_,_>")]
    pub map: HashMap<SmolStr, JsonValueWithNoDuplicateKeys>,
}

/// Serde JSON format for a single entity
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct EntityJson {
    /// UID of the entity, specified in any form accepted by `EntityUidJson`
    uid: EntityUidJson,
    /// attributes, whose values can be any JSON value.
    /// (Probably a `CedarValueJson`, but for schema-based parsing, it could for
    /// instance be an `EntityUidJson` if we're expecting an entity reference,
    /// so for now we leave it in its raw json-value form, albeit not allowing
    /// any duplicate keys in any records that may occur in an attribute value
    /// (even nested).)
    #[serde(default)]
    // the annotation covers duplicates in this `HashMap` itself, while the `JsonValueWithNoDuplicateKeys` covers duplicates in any records contained in attribute values (including recursively)
    attrs: Option<DeduplicatedMap>,
    #[serde(default)]
    /// Parents of the entity, specified in any form accepted by `EntityUidJson`
    parents: Option<Vec<EntityUidJson>>,
    #[serde(default)]
    // the annotation covers duplicates in this `HashMap` itself, while the `JsonValueWithNoDuplicateKeys` covers duplicates in any records contained in tag values (including recursively)
    // Note that unlike the concrete JSON entity format, when the `tags` field
    // is missing, it means `tags` are unknown
    // This is because we need to represent `tags` being unknowns
    tags: Option<DeduplicatedMap>,
}

/// The partial entity
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialEntity {
    // The uid of the partial entity
    uid: EntityUID,
    // Optional attributes
    attrs: Option<PartialRecord>,
    // Optional ancestors
    ancestors: Option<HashSet<EntityUID>>,
    // Optional tags
    tags: Option<PartialRecord>,
}

impl PartialEntity {
    fn from_non_action_entity(
        value: Entity,
        schema: &ValidatorSchema,
    ) -> Result<Self, EntitiesError> {
        let (uid, attrs, ancestors, mut parents, tags) = value.into_inner();
        parents.extend(ancestors);
        // Concrete attributes and tags are closed; `Self::new` closes them against the schema.
        let attrs = PartialRecord::closed(
            attrs
                .into_iter()
                .map(|(a, v)| Ok((a, AttrState::Value(Value::try_from(v)?))))
                .collect::<Result<Vec<_>, EntitiesError>>()?,
        );
        let tags = PartialRecord::closed(
            tags.into_iter()
                .map(|(a, v)| Ok((a, AttrState::Value(Value::try_from(v)?))))
                .collect::<Result<Vec<_>, EntitiesError>>()?,
        );
        Self::new(uid, Some(attrs), Some(parents), Some(tags), schema)
    }

    fn from_action_entity(e: &Entity, schema: &ValidatorSchema) -> Result<Self, EntitiesError> {
        // Actions cannot have attributes or tags
        if let Some(attr) = e.keys().next() {
            return Err(EntityValidationError::from(
                EntitySchemaConformanceError::unexpected_entity_attr(e.uid().clone(), attr.clone()),
            )
            .into());
        }
        if let Some(tag) = e.tag_keys().next() {
            return Err(EntityValidationError::from(
                EntitySchemaConformanceError::unexpected_entity_tag(e.uid().clone(), tag.clone()),
            )
            .into());
        }
        // Concrete, so closed.
        Self::new(
            e.uid().clone(),
            Some(PartialRecord::closed([])),
            Some(e.ancestors().cloned().collect()),
            Some(PartialRecord::closed([])),
            schema,
        )
    }

    /// Convert a concrete `Entity` into a `PartialEntity`
    pub fn from_entity(e: Entity, schema: &ValidatorSchema) -> Result<Self, EntitiesError> {
        if e.uid().is_action() {
            Self::from_action_entity(&e, schema)
        } else {
            Self::from_non_action_entity(e, schema)
        }
    }

    /// Construct a new [`PartialEntity`]
    pub fn new(
        uid: EntityUID,
        attrs: Option<PartialRecord>,
        ancestors: Option<HashSet<EntityUID>>,
        tags: Option<PartialRecord>,
        schema: &ValidatorSchema,
    ) -> Result<Self, EntitiesError> {
        let mut e = Self {
            uid,
            attrs,
            ancestors,
            tags,
        };
        e.validate(schema)?;
        e.close(schema);
        Ok(e)
    }

    /// Get the uid of this partial entity
    pub fn uid(&self) -> &EntityUID {
        &self.uid
    }

    /// Get the optional attributes of this partial entity
    pub fn attrs(&self) -> Option<&PartialRecord> {
        self.attrs.as_ref()
    }

    /// Get the optional ancestors of this partial entity
    pub fn ancestors(&self) -> Option<&HashSet<EntityUID>> {
        self.ancestors.as_ref()
    }

    /// Get the optional tags of this partial entity
    pub fn tags(&self) -> Option<&PartialRecord> {
        self.tags.as_ref()
    }

    /// Check if an [`Entity`] is consistent with a [`PartialEntity`]
    pub(crate) fn check_consistency(&self, entity: &Entity) -> Result<(), EntityConsistencyError> {
        // `Entity` stores values as the old `PartialValue`, but we should never see the unknown here.
        fn as_values<'a>(
            pairs: impl Iterator<Item = (&'a SmolStr, &'a PartialValue)>,
        ) -> Result<BTreeMap<SmolStr, Value>, SmolStr> {
            pairs
                .map(|(a, pv)| match pv {
                    PartialValue::Value(v) => Ok((a.clone(), v.clone())),
                    PartialValue::Residual(_) => Err(a.clone()),
                })
                .collect()
        }

        if let Some(attrs) = &self.attrs {
            let other_attrs = as_values(entity.attrs()).map_err(|attr| UnknownAttributeError {
                uid: self.uid.clone(),
                attr,
            })?;
            if !attrs.check_consistency(&other_attrs) {
                return Err(MismatchedAttributeError {
                    uid: self.uid.clone(),
                }
                .into());
            }
        }
        if let Some(ancestors) = &self.ancestors {
            let other_ancestors: HashSet<EntityUID> = entity.ancestors().cloned().collect();
            if ancestors != &other_ancestors {
                return Err(MismatchedAncestorError {
                    uid: self.uid.clone(),
                }
                .into());
            }
        }
        if let Some(tags) = &self.tags {
            let other_tags = as_values(entity.tags()).map_err(|tag| UnknownTagError {
                uid: self.uid.clone(),
                tag,
            })?;
            if !tags.check_consistency(&other_tags) {
                return Err(MismatchedTagError {
                    uid: self.uid.clone(),
                }
                .into());
            }
        }
        Ok(())
    }
}

/// Parse a JSON map of attribute/tag values into a [`PartialRecord`]
///
/// `type_of` returns the expected [`SchemaType`] for a given key (tag or attribute). If `uid`'s
/// entity type is not declared in the schema, an `UnexpectedEntityType` error
/// is raised.
fn parse_value_map(
    map: DeduplicatedMap,
    uid: &EntityUID,
    unexpected: impl Fn(SmolStr) -> EntitySchemaConformanceError,
    vparser: &ValueParser<'_>,
    type_of: impl Fn(&str) -> Option<SchemaType>,
) -> Result<PartialRecord, JsonDeserializationError> {
    let unexpected = |key: SmolStr| JsonDeserializationError::Concrete(unexpected(key).into());
    let eval = RestrictedEvaluator::new(Extensions::all_available());
    map.map
        .into_iter()
        .map(|(k, v)| {
            let schema_attr_ty = type_of(&k).ok_or_else(|| unexpected(k.clone()))?;
            let expr =
                vparser.val_into_restricted_expr(v.into(), Some(&schema_attr_ty), &|| {
                    JsonDeserializationErrorContext::EntityAttribute {
                        uid: uid.clone(),
                        attr: k.clone(),
                    }
                })?;
            // Concrete entity JSON states a fully known value for every listed attribute or tag.
            Ok((k, AttrState::Value(eval.interpret(expr.as_borrowed())?)))
        })
        .collect()
}

/// Parse an [`EntityJson`] into a [`PartialEntity`] according to `schema`
pub fn parse_ejson(
    e: EntityJson,
    schema: &ValidatorSchema,
) -> Result<PartialEntity, JsonDeserializationError> {
    let uid = e
        .uid
        .into_euid(&|| JsonDeserializationErrorContext::EntityUid)?;
    let core_schema = CoreSchema::new(schema);

    if uid.is_action() {
        return Err(UnexpectedActionError { action: uid }.into());
    }
    let vparser = ValueParser::new(Extensions::all_available());
    let schema_ty = core_schema.entity_type(uid.entity_type()).ok_or_else(|| {
        JsonDeserializationError::Concrete(
            EntitySchemaConformanceError::unexpected_entity_type(&core_schema, uid.clone()).into(),
        )
    })?;
    let attrs = e
        .attrs
        .map(|m| {
            parse_value_map(
                m,
                &uid,
                |k| EntitySchemaConformanceError::unexpected_entity_attr(uid.clone(), k),
                &vparser,
                |k| schema_ty.attr_type(k),
            )
        })
        .transpose()?;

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

    let tags = e
        .tags
        .map(|m| {
            parse_value_map(
                m,
                &uid,
                |k| EntitySchemaConformanceError::unexpected_entity_tag(uid.clone(), k),
                &vparser,
                |_| schema_ty.tag_type(),
            )
        })
        .transpose()?;

    Ok(PartialEntity {
        uid,
        attrs,
        ancestors,
        tags,
    })
}

impl TCNode<EntityUID> for PartialEntity {
    fn add_edge_to(&mut self, k: EntityUID) {
        self.add_ancestor(k);
    }

    fn get_key(&self) -> EntityUID {
        self.uid.clone()
    }

    fn has_edge_to(&self, k: &EntityUID) -> bool {
        match self.ancestors.as_ref() {
            Some(ancestors) => ancestors.contains(k),
            None => false,
        }
    }

    fn out_edges(&self) -> Box<dyn Iterator<Item = &EntityUID> + '_> {
        match self.ancestors.as_ref() {
            Some(ancestors) => Box::new(ancestors.iter()),
            None => Box::new(std::iter::empty()),
        }
    }

    fn reset_edges(&mut self) {}
}

impl PartialEntity {
    /// This method should be only called on entities that have known ancestors
    pub(crate) fn add_ancestor(&mut self, uid: EntityUID) {
        #[expect(
            clippy::expect_used,
            reason = "this method should be only called on entities that have known ancestors"
        )]
        self.ancestors
            .as_mut()
            .expect("should not be unknown")
            .insert(uid);
    }

    /// Apply the schema to this entity's attributes and tags, as by [`PartialRecord::close`].
    ///
    /// Closes records in tag values against the tag type. The tag key set is unchanged, since the
    /// schema declares none.
    fn close(&mut self, schema: &ValidatorSchema) {
        let Some(et) = schema.get_entity_type(self.uid.entity_type()) else {
            return;
        };
        if let Some(attrs) = &self.attrs {
            self.attrs = Some(attrs.close(et.attributes()));
        }
        if let (Some(tags), Some(tag_ty)) = (&self.tags, et.tag_type()) {
            self.tags = Some(tags.close_values(tag_ty));
        }
    }

    /// Validate `self` according to `schema`
    pub fn validate(&self, schema: &ValidatorSchema) -> Result<(), EntityValidationError> {
        let core_schema = CoreSchema::new(schema);
        let uid = &self.uid;
        let etype = uid.entity_type();

        if self.uid.is_action() {
            if let Some(attrs) = &self.attrs {
                if let Some((attr, _)) = attrs.attrs().next() {
                    return Err(EntitySchemaConformanceError::unexpected_entity_attr(
                        uid.clone(),
                        attr.clone(),
                    )
                    .into());
                }
            }
            if let Some(tags) = &self.tags {
                if let Some((tag, _)) = tags.attrs().next() {
                    return Err(EntitySchemaConformanceError::unexpected_entity_tag(
                        uid.clone(),
                        tag.clone(),
                    )
                    .into());
                }
            }
            if let Some(action) = core_schema.action(uid) {
                if let Some(ancestors) = &self.ancestors {
                    let schema_ancestors: HashSet<EntityUID> =
                        action.ancestors().cloned().collect();
                    if &schema_ancestors != ancestors {
                        return Err(MismatchedActionAncestorsError {
                            action: uid.clone(),
                        }
                        .into());
                    }
                }
            } else {
                return Err(EntitySchemaConformanceError::UndeclaredAction(
                    crate::entities::conformance::err::UndeclaredAction { uid: uid.clone() },
                )
                .into());
            }
            return Ok(());
        }
        validate_euid(&core_schema, uid).map_err(EntitySchemaConformanceError::from)?;
        let schema_etype = core_schema.entity_type(etype).ok_or_else(|| {
            EntitySchemaConformanceError::unexpected_entity_type(&core_schema, uid.clone())
        })?;
        // As in `EntitySchemaConformanceChecker::validate_entity`:
        // external entity validation is not allowed.
        if schema_etype.is_external() {
            return Err(EntitySchemaConformanceError::from(
                crate::entities::conformance::err::ExternalEntityTypeError { uid: uid.clone() },
            )
            .into());
        }
        let checker =
            EntitySchemaConformanceChecker::new(&core_schema, Extensions::all_available());
        if let Some(ancestors) = &self.ancestors {
            checker.validate_entity_ancestors(uid, ancestors.iter(), &schema_etype)?;
        }
        if let Some(attrs) = &self.attrs {
            validate_partial_record_as_attrs(attrs, uid, &schema_etype, &core_schema)?;
        }
        if let Some(tags) = &self.tags {
            validate_partial_record_as_tags(tags, uid, &schema_etype, &core_schema)?;
        }
        Ok(())
    }
}

/// Typecheck the known parts of `state` against `expected_ty`. Whether the key may exist or be
/// absent is the caller's check.
pub(crate) fn typecheck_attr_state(
    state: &AttrState,
    expected_ty: &SchemaType,
    extensions: &Extensions<'_>,
) -> Result<(), PartialTypecheckError> {
    match state {
        AttrState::Value(v) => {
            // no partial state, delegate to concrete typechecking
            Ok(typecheck_value_against_schematype(
                &v.clone().into(),
                expected_ty,
                extensions,
            )?)
        }
        AttrState::PartialRecord(rec) => typecheck_partial_record(rec, expected_ty, extensions),
        // The caller checks that the key may exist or be absent.
        AttrState::Present | AttrState::Absent | AttrState::Unknown => Ok(()),
    }
}

/// Is the partial record `rec` valid as a record of type `expected_ty`?
pub(crate) fn typecheck_partial_record(
    rec: &PartialRecord,
    expected_ty: &SchemaType,
    extensions: &Extensions<'_>,
) -> Result<(), PartialTypecheckError> {
    let SchemaType::Record { attrs, .. } = expected_ty else {
        return Err(PartialRecordTypeMismatchError::not_a_record(expected_ty.clone()).into());
    };

    for (k, aty) in attrs {
        match rec.attr(k) {
            AttrState::Absent if aty.required => {
                // The attribute is explicitly absent, but the type requires it.
                return Err(PartialRecordTypeMismatchError::absent_required_attr(
                    expected_ty.clone(),
                    k.clone(),
                )
                .into());
            }
            state => typecheck_attr_state(state, &aty.attr_type, extensions)?,
        }
    }

    if let Some((k, _)) = rec.attrs().find(|(k, _)| attrs.get(*k).is_none()) {
        // The record states something about an attribute the schema doesn't
        // declare. We could soundly accept `Absent` or `Unknown` if that turns
        // out to be useful, but rejecting it seems more likely to catch
        // mistakes.
        return Err(PartialRecordTypeMismatchError::unexpected_attr(
            expected_ty.clone(),
            k.clone(),
        )
        .into());
    }
    Ok(())
}

fn validate_partial_attr<S: Schema>(
    partial_val: &AttrState,
    expected_ty: &SchemaType,
    uid: &EntityUID,
    key: &SmolStr,
    kind: AttrOrTag,
    schema: &S,
) -> Result<(), EntityValidationError> {
    typecheck_attr_state(partial_val, expected_ty, Extensions::all_available()).map_err(
        |e| -> EntityValidationError {
            let uid = uid.clone();
            let key = key.clone();
            match e {
                PartialTypecheckError::Concrete(TypecheckError::TypeMismatch(e)) => {
                    EntitySchemaConformanceError::type_mismatch(uid, key, kind, e).into()
                }
                PartialTypecheckError::Concrete(TypecheckError::ExtensionFunctionLookup(e)) => {
                    EntitySchemaConformanceError::extension_function_lookup(uid, key, kind, e)
                        .into()
                }
                PartialTypecheckError::PartialRecord(err) => EntityPartialRecordTypeMismatchError {
                    uid,
                    key,
                    kind,
                    err,
                }
                .into(),
            }
        },
    )?;
    partial_val
        .validate_euids(schema)
        .map_err(EntitySchemaConformanceError::from)?;
    Ok(())
}

/// Validate a `PartialRecord` as entity attributes against the schema.
fn validate_partial_record_as_attrs<S: Schema>(
    record: &PartialRecord,
    uid: &EntityUID,
    schema_etype: &impl EntityTypeDescription,
    schema: &S,
) -> Result<(), EntityValidationError> {
    if let Some(absent) = schema_etype
        .required_attrs()
        .find(|attr| matches!(record.attr(attr), AttrState::Absent))
    {
        return Err(EntitySchemaConformanceError::missing_entity_attr(uid.clone(), absent).into());
    }

    for (attr, partial_val) in record.attrs() {
        // Any state stated for an undeclared attribute is an error. An absent or unknown one is
        // consistent with the schema, but stating one is most likely a mistake.
        let Some(expected_ty) = schema_etype.attr_type(attr) else {
            return Err(EntitySchemaConformanceError::unexpected_entity_attr(
                uid.clone(),
                attr.clone(),
            )
            .into());
        };
        validate_partial_attr(
            partial_val,
            &expected_ty,
            uid,
            attr,
            AttrOrTag::Attr,
            schema,
        )?
    }
    Ok(())
}

/// Validate a [`PartialRecord`] as entity tags against the schema.
fn validate_partial_record_as_tags<S: Schema>(
    record: &PartialRecord,
    uid: &EntityUID,
    schema_etype: &impl EntityTypeDescription,
    schema: &S,
) -> Result<(), EntityValidationError> {
    match schema_etype.tag_type() {
        None => {
            // No tags allowed, so stating anything about a tag is an error, even that it is absent or unknown.
            if let Some((tag, _)) = record.attrs().next() {
                return Err(EntitySchemaConformanceError::unexpected_entity_tag(
                    uid.clone(),
                    tag.clone(),
                )
                .into());
            }
        }
        // Tags share one declared type and have no fixed key set, so any key is allowed and every
        // value is checked against the same type.
        Some(expected_ty) => {
            for (tag, partial_val) in record.attrs() {
                validate_partial_attr(partial_val, &expected_ty, uid, tag, AttrOrTag::Tag, schema)?;
            }
        }
    }
    Ok(())
}

// Validate if ancestors are well-formed
// i.e., ancestors of any ancestor of a `PartialEntity` should not be unknown
// This ensures that we can always compute a TC for entities with concrete
// ancestors
pub(crate) fn validate_concrete_ancestors_concrete(
    entities: &HashMap<EntityUID, PartialEntity>,
) -> Result<(), AncestorValidationError> {
    for e in entities.values() {
        if let Some(ancestors) = e.ancestors.as_ref() {
            for ancestor in ancestors {
                if let Some(ancestor_entity) = entities.get(ancestor) {
                    if ancestor_entity.ancestors.is_none() {
                        return Err(AncestorValidationError {
                            uid: e.uid.clone(),
                            ancestor: ancestor.clone(),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// The partial entity store
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartialEntities {
    /// Important internal invariant: for any `Entities` object that exists,
    /// the `ancestor` relation is transitively closed.
    entities: HashMap<EntityUID, PartialEntity>,
}

impl PartialEntities {
    /// Get an empty partial entities
    pub fn new() -> Self {
        Self::default()
    }

    /// Get an iterator of entities
    pub fn entities(&self) -> impl Iterator<Item = &PartialEntity> {
        self.entities.values()
    }

    /// Compute transitive closure
    pub fn compute_tc(&mut self) -> Result<(), TcError<EntityUID>> {
        compute_tc(&mut self.entities, true)
    }

    /// Check that the tc is computed and forms a dag
    pub fn enforce_tc_and_dag(&self) -> Result<(), TcError<EntityUID>> {
        enforce_tc_and_dag(&self.entities)
    }

    /// Get the `PartialEntity` with this identifier
    pub fn get(&self, euid: &EntityUID) -> Option<&PartialEntity> {
        self.entities.get(euid)
    }

    /// Get the ancestors for this `PartialEntity`
    ///
    /// Returns ancestors if this entity exists and its ancestors are known. TPE treats a missing
    /// entity and unknown ancestors identically. If you need to distinguish them, get the full
    /// partial entity (if it exists) using [`PartialEntities::get`].
    pub fn get_ancestors(&self, euid: &EntityUID) -> Option<&HashSet<EntityUID>> {
        self.get(euid).and_then(|e| e.ancestors())
    }

    /// Get the attributes for this `PartialEntity`
    ///
    /// Returns attributes if this entity exists and its attributes are known. TPE treats a missing
    /// entity and unknown attributes identically. If you need to distinguish them, get the full
    /// partial entity (if it exists) using [`PartialEntities::get`].
    pub fn get_attrs(&self, euid: &EntityUID) -> Option<&PartialRecord> {
        self.get(euid).and_then(|e| e.attrs())
    }

    /// Get the tags for this `PartialEntity`
    ///
    /// Returns tags if this entity exists and its tags are known. TPE treats a missing entity and
    /// unknown tags identically. If you need to distinguish them, get the full partial entity (if
    /// it exists) using [`PartialEntities::get`].
    pub fn get_tags(&self, euid: &EntityUID) -> Option<&PartialRecord> {
        self.get(euid).and_then(|e| e.tags())
    }

    /// Check if there is a `PartialEntity` with identifier
    pub fn contains_entity(&self, euid: &EntityUID) -> bool {
        self.entities.contains_key(euid)
    }

    /// Shared internal constructor for building from maps. Validates each
    /// entity, concreteness of the ancestor hierarchy, and optionally compute
    /// the transitive closure. Also inserts actions entities from the schema.
    fn from_entities_map(
        entities: HashMap<EntityUID, PartialEntity>,
        schema: &ValidatorSchema,
        compute_tc: bool,
    ) -> Result<Self, EntitiesError> {
        entities.values().try_for_each(|e| e.validate(schema))?;
        validate_concrete_ancestors_concrete(&entities)?;
        let mut entities = Self { entities };
        if compute_tc {
            entities.compute_tc()?;
        }
        entities.insert_actions(schema);
        Ok(entities)
    }

    fn collect_unique(
        entities: impl Iterator<Item = PartialEntity>,
    ) -> Result<HashMap<EntityUID, PartialEntity>, EntitiesError> {
        let mut map: HashMap<EntityUID, PartialEntity> = HashMap::new();
        for entity in entities {
            match map.entry(entity.uid.clone()) {
                Entry::Vacant(e) => {
                    e.insert(entity);
                }
                Entry::Occupied(e) => {
                    return Err(Duplicate {
                        euid: e.key().clone(),
                    }
                    .into())
                }
            }
        }
        Ok(map)
    }

    /// Construct `PartialEntities` from `Entities`, ensuring that the entities are valid.
    /// TC is already computed in the source `Entities`, so we skip recomputation.
    pub fn from_concrete(
        entities: Entities,
        schema: &ValidatorSchema,
    ) -> Result<Self, EntitiesError> {
        let entities_map: HashMap<EntityUID, PartialEntity> = entities
            .into_iter()
            .map(|e| PartialEntity::from_entity(e, schema).map(|pe| (pe.uid.clone(), pe)))
            .try_collect()?;
        // TC is already computed in the source Entities — the conversion to
        // PartialEntity preserves all ancestors (direct + indirect).
        Self::from_entities_map(entities_map, schema, false)
    }

    /// Construct `PartialEntities` from an iterator
    pub fn from_entities(
        entity_mappings: impl Iterator<Item = PartialEntity>,
        schema: &ValidatorSchema,
    ) -> Result<Self, EntitiesError> {
        Self::from_entities_map(Self::collect_unique(entity_mappings)?, schema, true)
    }

    /// Add a partial entity without checking if it conforms to the schema,
    /// assuming the TC is already computed.
    /// Errors on duplicate entries.
    pub(crate) fn add_entity_trusted(
        &mut self,
        uid: EntityUID,
        entity: PartialEntity,
    ) -> Result<(), EntitiesError> {
        match self.entities.entry(uid) {
            Entry::Vacant(e) => {
                e.insert(entity);
            }
            Entry::Occupied(e) => {
                return Err(Duplicate {
                    euid: e.key().clone(),
                }
                .into())
            }
        }

        Ok(())
    }

    /// Add a set of partial entities to this store,
    /// erroring on duplicates.
    pub fn add_entities(
        &mut self,
        entity_mappings: impl Iterator<Item = (EntityUID, PartialEntity)>,
        schema: &ValidatorSchema,
        tc_computation: TCComputation,
    ) -> Result<(), EntitiesError> {
        let mut entities_touched: HashSet<EntityUID> = HashSet::new();
        for (id, entity) in entity_mappings {
            entity.validate(schema)?;
            entities_touched.insert(id.clone());
            self.add_entity_trusted(id, entity)?;
        }

        validate_concrete_ancestors_concrete(&self.entities)?;

        match tc_computation {
            TCComputation::AssumeAlreadyComputed => (),
            TCComputation::EnforceAlreadyComputed => {
                self.enforce_tc_and_dag()?;
            }
            TCComputation::ComputeNow => {
                for entity in self.entities.values() {
                    if let Some(ancestors) = entity.ancestors.as_ref() {
                        if !entities_touched.is_disjoint(ancestors) {
                            entities_touched.insert(entity.uid.clone());
                        }
                    }
                }
                repair_tc(&entities_touched, &mut self.entities, true)?;
            }
        }
        Ok(())
    }

    // Insert action entities from the schema
    // Overwriting existing action entities is fine because they should come
    // from schema or be consistent with schema anyways
    fn insert_actions(&mut self, schema: &ValidatorSchema) {
        for (uid, action) in &schema.actions {
            let ancestors = action.ancestors().cloned().collect();
            self.entities.insert(
                uid.clone(),
                PartialEntity {
                    uid: uid.clone(),
                    attrs: Some(PartialRecord::closed([])),
                    ancestors: Some(ancestors),
                    tags: Some(PartialRecord::closed([])),
                },
            );
        }
    }

    /// Construct [`PartialEntities`] from a JSON list
    pub fn from_json_value(
        value: serde_json::Value,
        schema: &ValidatorSchema,
    ) -> Result<Self, EntitiesError> {
        let entities: Vec<EntityJson> = serde_json::from_value(value)
            .map_err(|e| JsonDeserializationError::Concrete(e.into()))?;
        let parsed = entities
            .into_iter()
            .map(|e| {
                parse_ejson(e, schema).map(|mut e| {
                    e.close(schema);
                    e
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_entities_map(Self::collect_unique(parsed.into_iter())?, schema, true)
    }

    /// Check if [`PartialEntities`] are consistent with [`Entities`]
    pub fn check_consistency(&self, concrete: &Entities) -> Result<(), EntitiesConsistencyError> {
        for (uid, e) in &self.entities {
            match concrete.entity(uid) {
                Dereference::NoSuchEntity => {
                    return Err(MissingEntityError { uid: uid.clone() }.into());
                }
                Dereference::Residual(_) => {
                    return Err(UnknownEntityError { uid: uid.clone() }.into());
                }
                Dereference::Data(entity) => e.check_consistency(entity)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use crate::entities::conformance::err::EntitySchemaConformanceError;
    use crate::entities::json::err::JsonDeserializationError as ConcreteJsonDeserializationError;
    use crate::tpe::err::AncestorValidationError;
    use crate::tpe::err::{EntitiesError, EntityValidationError, JsonDeserializationError};
    use crate::tpe::value::{AttrState, PartialRecord};
    use crate::validator::ValidatorSchema;
    use crate::{
        ast::{EntityUID, Value},
        extensions::Extensions,
    };
    use cool_asserts::assert_matches;
    use rstest::rstest;

    use super::{
        parse_ejson, validate_concrete_ancestors_concrete, EntityJson, PartialEntities,
        PartialEntity,
    };

    #[track_caller]
    fn basic_schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            r#"
        entity A {
            a? : String,
            b? : Long,
            c? : {"x" : Bool}
        } tags Long;
         action a appliesTo {
           principal : A,
           resource : A
         };
        "#,
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    #[test]
    fn basic() {
        let schema = basic_schema();
        // unlike the existing JSON format, absence of `tags` or `tags` being
        // `null` means unknown tags, as opposed to empty tags
        let json = serde_json::json!(
            {
                "uid" : {
                    "type" : "A",
                    "id" : "",
                },
                "tags" : null,
            }
        );
        let ejson: EntityJson = serde_json::from_value(json).expect("should parse");
        assert_matches!(parse_ejson(ejson, &schema), Ok(e) => {
            assert_eq!(e, PartialEntity { uid: r#"A::"""#.parse().unwrap(), attrs: None, ancestors: None, tags: None });
        });

        // empty tags need to be specified explicitly
        let schema = basic_schema();
        let json = serde_json::json!(
            {
                "uid" : {
                    "type" : "A",
                    "id" : "",
                },
                "tags" : {},
            }
        );
        let ejson: EntityJson = serde_json::from_value(json).expect("should parse");
        assert_matches!(parse_ejson(ejson, &schema), Ok(e) => {
            assert_eq!(e, PartialEntity { uid: r#"A::"""#.parse().unwrap(), attrs: None, ancestors: None, tags: Some(PartialRecord::new()) });
        });

        let schema = basic_schema();
        let json = serde_json::json!(
            {
                "uid" : {
                    "type" : "A",
                    "id" : "",
                },
                "parents" : [],
                "attrs" : {},
                "tags" : {},
            }
        );
        let ejson: EntityJson = serde_json::from_value(json).expect("should parse");
        assert_matches!(parse_ejson(ejson, &schema), Ok(e) => {
            assert_eq!(e, PartialEntity { uid: r#"A::"""#.parse().unwrap(), attrs: Some(PartialRecord::new()), ancestors: Some(HashSet::default()), tags: Some(PartialRecord::new()) });
        });

        let schema = basic_schema();
        let json = serde_json::json!(
            {
                "uid" : {
                    "type" : "A",
                    "id" : "",
                },
                "parents" : [],
                "attrs" : {
                    "b" : 1,
                    "c" : {"x": false},
                },
                "tags" : {},
            }
        );
        let ejson: EntityJson = serde_json::from_value(json).expect("should parse");
        assert_matches!(parse_ejson(ejson, &schema), Ok(e) => {
            let expected_attrs = [
                ("b".into(), AttrState::Value(1.into())),
                ("c".into(), AttrState::Value(Value::record(std::iter::once(("x", false)), None))),
            ].into_iter().collect();
            assert_eq!(e, PartialEntity { uid: r#"A::"""#.parse().unwrap(), attrs: Some(expected_attrs), ancestors: Some(HashSet::default()), tags: Some(PartialRecord::new()) });
        });
    }

    fn two_type_schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            r#"entity NoTags { a: Long };
               entity WithTags { a: Long } tags Long;"#,
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    #[rstest]
    #[case::undeclared_attr(
        serde_json::json!([{ "uid": {"type":"NoTags","id":"x"}, "attrs": {"bogus": 1} }]),
        |e: &_| matches!(e, EntitySchemaConformanceError::UnexpectedEntityAttr(_))
    )]
    #[case::tag_when_no_tags_declared(
        serde_json::json!([{ "uid": {"type":"NoTags","id":"x"}, "tags": {"t": 1} }]),
        |e: &_| matches!(e, EntitySchemaConformanceError::UnexpectedEntityTag(_))
    )]
    fn undescribed_json_keys_rejected(
        #[case] json: serde_json::Value,
        #[case] is_expected: impl Fn(&EntitySchemaConformanceError) -> bool,
    ) {
        assert_matches!(
            PartialEntities::from_json_value(json, &two_type_schema()),
            Err(EntitiesError::Deserialization(JsonDeserializationError::Concrete(
                ConcreteJsonDeserializationError::EntitySchemaConformance(e)
            ))) => assert!(is_expected(&e), "{e:?}")
        );
    }

    /// The key is accepted and its value is known.
    #[rstest]
    #[case::tag_when_tags_declared(
        serde_json::json!([{ "uid": {"type":"WithTags","id":"x"}, "tags": {"t": 1} }]),
        r#"WithTags::"x""#,
        PartialEntity::tags,
        "t"
    )]
    #[case::declared_attr(
        serde_json::json!([{ "uid": {"type":"NoTags","id":"x"}, "attrs": {"a": 1} }]),
        r#"NoTags::"x""#,
        PartialEntity::attrs,
        "a"
    )]
    fn described_json_keys_accepted(
        #[case] json: serde_json::Value,
        #[case] uid: &str,
        #[case] get: fn(&PartialEntity) -> Option<&PartialRecord>,
        #[case] key: &str,
    ) {
        assert_matches!(
            PartialEntities::from_json_value(json, &two_type_schema()),
            Ok(entities) => {
                let e = entities.get(&uid.parse().unwrap()).unwrap();
                assert_eq!(get(e).map(|r| r.attr(key)), Some(&AttrState::Value(1.into())));
            }
        );
    }

    /// A concrete action entity with the given attributes and tags.
    fn action_entity(
        attrs: Vec<(smol_str::SmolStr, Value)>,
        tags: Vec<(smol_str::SmolStr, Value)>,
    ) -> crate::ast::Entity {
        crate::ast::Entity::new_with_attr_partial_value(
            r#"Action::"a""#.parse().unwrap(),
            attrs.into_iter().map(|(k, v)| (k, v.into())),
            HashSet::new(),
            HashSet::new(),
            tags.into_iter().map(|(k, v)| (k, v.into())),
        )
    }

    #[rstest]
    #[case::attr(
        vec![("bogus".into(), 1.into())],
        vec![],
        |e: &_| matches!(e, EntitySchemaConformanceError::UnexpectedEntityAttr(_))
    )]
    #[case::tag(
        vec![],
        vec![("t".into(), 1.into())],
        |e: &_| matches!(e, EntitySchemaConformanceError::UnexpectedEntityTag(_))
    )]
    fn action_entity_attrs_and_tags_rejected(
        #[case] attrs: Vec<(smol_str::SmolStr, Value)>,
        #[case] tags: Vec<(smol_str::SmolStr, Value)>,
        #[case] is_expected: impl Fn(&EntitySchemaConformanceError) -> bool,
    ) {
        assert_matches!(
            PartialEntity::from_entity(action_entity(attrs, tags), &basic_schema()),
            Err(EntitiesError::Validation(EntityValidationError::Concrete(e))) => {
                assert!(is_expected(&e), "{e:?}")
            }
        );
    }

    #[test]
    fn action_entity_without_attrs_or_tags_accepted() {
        assert_matches!(
            PartialEntity::from_entity(action_entity(vec![], vec![]), &basic_schema()),
            Ok(e) => {
                assert_eq!(e.attrs(), Some(&PartialRecord::closed([])));
                assert_eq!(e.tags(), Some(&PartialRecord::closed([])));
            }
        );
    }

    #[test]
    fn invalid_hierarchy() {
        let uid_a: EntityUID = r#"A::"a""#.parse().unwrap();
        let uid_b: EntityUID = r#"A::"b""#.parse().unwrap();
        assert_matches!(
            validate_concrete_ancestors_concrete(&HashMap::from_iter([
                (
                    uid_a.clone(),
                    PartialEntity {
                        uid: uid_a,
                        ancestors: Some(HashSet::from_iter([uid_b.clone()])),
                        attrs: None,
                        tags: None
                    }
                ),
                (
                    uid_b.clone(),
                    PartialEntity {
                        uid: uid_b,
                        ancestors: None,
                        attrs: None,
                        tags: None
                    }
                )
            ])),
            Err(AncestorValidationError { .. })
        )
    }

    #[test]
    fn tc_computation() {
        let a = PartialEntity {
            uid: r#"E::"a""#.parse().unwrap(),
            attrs: None,
            ancestors: Some(HashSet::from_iter([
                r#"E::"b""#.parse().unwrap(),
                r#"E::"c""#.parse().unwrap(),
            ])),
            tags: None,
        };
        let b = PartialEntity {
            uid: r#"E::"b""#.parse().unwrap(),
            attrs: None,
            ancestors: Some(HashSet::from_iter([r#"E::"d""#.parse().unwrap()])),
            tags: None,
        };
        let c = PartialEntity {
            uid: r#"E::"c""#.parse().unwrap(),
            attrs: None,
            ancestors: Some(HashSet::from_iter([r#"E::"e""#.parse().unwrap()])),
            tags: None,
        };
        let e = PartialEntity {
            uid: r#"E::"e""#.parse().unwrap(),
            attrs: None,
            ancestors: Some(HashSet::from_iter([r#"E::"f""#.parse().unwrap()])),
            tags: None,
        };
        let x = PartialEntity {
            uid: r#"E::"x""#.parse().unwrap(),
            attrs: None,
            ancestors: None,
            tags: None,
        };
        let mut entities = PartialEntities {
            entities: vec![a, b, c, e, x]
                .into_iter()
                .map(|e| (e.uid.clone(), e))
                .collect(),
        };
        entities.compute_tc().expect("should compute tc");
        assert_eq!(
            entities
                .entities
                .get(&r#"E::"a""#.parse().unwrap())
                .as_ref()
                .unwrap()
                .ancestors
                .clone()
                .unwrap(),
            HashSet::from_iter([
                r#"E::"b""#.parse().unwrap(),
                r#"E::"c""#.parse().unwrap(),
                r#"E::"d""#.parse().unwrap(),
                r#"E::"e""#.parse().unwrap(),
                r#"E::"f""#.parse().unwrap()
            ])
        );
        assert_eq!(
            entities
                .entities
                .get(&r#"E::"b""#.parse().unwrap())
                .as_ref()
                .unwrap()
                .ancestors
                .clone()
                .unwrap(),
            HashSet::from_iter([r#"E::"d""#.parse().unwrap(),])
        );
        assert_eq!(
            entities
                .entities
                .get(&r#"E::"c""#.parse().unwrap())
                .as_ref()
                .unwrap()
                .ancestors
                .clone()
                .unwrap(),
            HashSet::from_iter([r#"E::"e""#.parse().unwrap(), r#"E::"f""#.parse().unwrap()])
        );
        assert_eq!(
            entities
                .entities
                .get(&r#"E::"e""#.parse().unwrap())
                .as_ref()
                .unwrap()
                .ancestors
                .clone()
                .unwrap(),
            HashSet::from_iter([r#"E::"f""#.parse().unwrap()])
        );
        assert_eq!(
            entities
                .entities
                .get(&r#"E::"x""#.parse().unwrap())
                .as_ref()
                .unwrap()
                .ancestors,
            None
        );
    }
}

#[cfg(test)]
mod test_validate {
    use super::*;
    use crate::entities::conformance::err::EntitySchemaConformanceError;
    use crate::tpe::err::{EntityValidationError, MismatchedActionAncestorsError};
    use cool_asserts::assert_matches;
    use insta::assert_snapshot;
    use rstest::rstest;

    fn test_schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            r#"
            entity User {
                name: String,
            } tags String;

            entity Resource;

            external entity Ext;

            action view appliesTo {
                principal: User,
                resource: Resource
            };
            "#,
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    #[test]
    fn valid_entity() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: Some(PartialRecord::from_iter([(
                "name".into(),
                AttrState::Value(Value::from("Alice")),
            )])),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::from_iter([(
                "department".into(),
                AttrState::Value(Value::from("Engineering")),
            )])),
        };

        assert_matches!(entity.validate(&schema), Ok(()));
    }

    #[test]
    fn valid_action() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"view\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(action.validate(&schema), Ok(()));
    }

    #[test]
    fn valid_action_with_unknown_ancestors() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"view\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: None,
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(action.validate(&schema), Ok(()));
    }

    #[test]
    fn valid_action_with_unknown_tags() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"view\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: Some(HashSet::new()),
            tags: None,
        };

        assert_matches!(action.validate(&schema), Ok(()));
    }

    #[test]
    fn valid_action_with_unknown_attrs() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"view\"".parse().unwrap(),
            attrs: None,
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(action.validate(&schema), Ok(()));
    }

    #[test]
    fn invalid_action_with_unexpected_attr() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"view\"".parse().unwrap(),
            attrs: Some(PartialRecord::from_iter([(
                "unexpected_attr".into(),
                AttrState::Value(Value::from("value")),
            )])),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(
            action.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::UnexpectedEntityAttr(_)
            ))
        );
    }

    #[test]
    fn invalid_action_with_unexpected_tag() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"view\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::from_iter([(
                "unexpected_tag".into(),
                AttrState::Value(Value::from("value")),
            )])),
        };

        assert_matches!(
            action.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::UnexpectedEntityTag(_)
            ))
        );
    }

    #[test]
    fn invalid_action_with_incorrect_ancestors() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"view\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: Some(HashSet::from_iter(["Action::\"other\"".parse().unwrap()])),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(
            action.validate(&schema),
            Err(EntityValidationError::MismatchedActionAncestors(
                MismatchedActionAncestorsError { .. }
            ))
        );
    }

    #[test]
    fn invalid_unexpected_action() {
        let schema = test_schema();
        let action = PartialEntity {
            uid: "Action::\"other\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(
            action.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::UndeclaredAction(_)
            ))
        );
    }

    #[test]
    fn invalid_unexpected_entity_type() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "UnknownType::\"test\"".parse().unwrap(),
            attrs: None,
            ancestors: None,
            tags: None,
        };

        assert_matches!(
            entity.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::UnexpectedEntityType(_)
            ))
        );
    }

    #[test]
    fn invalid_entity_invalid_ancestor() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: None,
            ancestors: Some(HashSet::from_iter(["Resource::\"doc1\"".parse().unwrap()])),
            tags: None,
        };

        assert_matches!(
            entity.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::InvalidAncestorType(_)
            ))
        );
    }

    #[test]
    fn invalid_entity_invalid_attr() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: Some(PartialRecord::from_iter([(
                "name".into(),
                AttrState::Value(Value::from(42)),
            )])),
            ancestors: None,
            tags: None,
        };

        assert_matches!(
            entity.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::TypeMismatch(_)
            ))
        );
    }

    #[test]
    fn invalid_entity_invalid_tag() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: None,
            ancestors: None,
            tags: Some(PartialRecord::from_iter([(
                "department".into(),
                AttrState::Value(Value::from(42)),
            )])),
        };

        assert_matches!(
            entity.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::TypeMismatch(_)
            ))
        );
    }

    /// An entity of an `external` type is rejected here as it is in
    /// `EntitySchemaConformanceChecker::validate_entity`, even when every part
    /// of it is left unknown.
    #[test]
    fn invalid_entity_of_external_type() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "Ext::\"x\"".parse().unwrap(),
            attrs: None,
            ancestors: None,
            tags: None,
        };

        assert_matches!(
            entity.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::ExternalEntityType(_)
            ))
        );
    }

    #[test]
    fn valid_entity_with_unknown_attrs() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: None,
            ancestors: Some(HashSet::new()),
            tags: None,
        };

        assert_matches!(entity.validate(&schema), Ok(()));
    }

    #[test]
    fn valid_entity_with_unknown_individual_attr() {
        let schema = test_schema();
        let attrs = PartialRecord::from_iter([("name".into(), AttrState::Present)]);
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: Some(attrs),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(entity.validate(&schema), Ok(()));
    }

    /// An undeclared attr is rejected in any state: `Present` claims it exists, and `Absent` or
    /// `Unknown` are consistent with the schema but most likely a mistake.
    #[rstest]
    #[case::present(AttrState::Present)]
    #[case::absent(AttrState::Absent)]
    #[case::unknown(AttrState::Unknown)]
    fn invalid_entity_unexpected_attr_state(#[case] state: AttrState) {
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: Some(PartialRecord::from_iter([
                ("name".into(), AttrState::Value(Value::from("Alice"))),
                ("bogus".into(), state),
            ])),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(
            entity.validate(&test_schema()),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::UnexpectedEntityAttr(_)
            ))
        );
    }

    /// For a type declaring no tags, stating anything about a tag is rejected.
    #[rstest]
    #[case::present(AttrState::Present)]
    #[case::absent(AttrState::Absent)]
    #[case::unknown(AttrState::Unknown)]
    fn invalid_entity_tag_state_when_no_tags_declared(#[case] state: AttrState) {
        let entity = PartialEntity {
            uid: "Resource::\"r\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::from_iter([("bogus".into(), state)])),
        };

        assert_matches!(
            entity.validate(&test_schema()),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::UnexpectedEntityTag(_)
            ))
        );
    }

    #[test]
    fn invalid_entity_absent_required_attr() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: Some(PartialRecord::from_iter([(
                "name".into(),
                AttrState::Absent,
            )])),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(
            entity.validate(&schema),
            Err(EntityValidationError::Concrete(
                EntitySchemaConformanceError::MissingRequiredEntityAttr(_)
            ))
        );
    }

    #[test]
    fn valid_entity_unstated_tag_when_no_tags_declared() {
        let schema = test_schema();
        let entity = PartialEntity {
            uid: "Resource::\"r\"".parse().unwrap(),
            attrs: Some(PartialRecord::new()),
            ancestors: Some(HashSet::new()),
            tags: Some(PartialRecord::new()),
        };

        assert_matches!(entity.validate(&schema), Ok(()));
    }

    fn validate_alice_attrs(attrs: PartialRecord) -> Result<(), EntityValidationError> {
        let schema = ValidatorSchema::from_cedarschema_str(
            "entity User { name: String, meta: { a: Long, b?: Long } };",
            Extensions::all_available(),
        )
        .unwrap()
        .0;
        PartialEntity {
            uid: "User::\"alice\"".parse().unwrap(),
            attrs: Some(attrs),
            ancestors: Some(HashSet::new()),
            tags: None,
        }
        .validate(&schema)
    }

    #[test]
    fn invalid_partial_record() {
        let err = |attr: &str, rec| {
            let err = validate_alice_attrs(PartialRecord::from_iter([(
                attr.into(),
                AttrState::PartialRecord(rec),
            )]))
            .unwrap_err();
            assert_matches!(err, EntityValidationError::PartialRecordTypeMismatch(_));
            err.to_string()
        };
        assert_snapshot!(
            err("meta", PartialRecord::from_iter([("a".into(), AttrState::Absent)])),
            @r#"in attribute `meta` on `User::"alice"`, type mismatch: partial record was expected to have type { "a" => (required) long, "b" => (optional) long }, but it states that the required attribute `a` is absent"#
        );
        assert_snapshot!(
            err("meta", PartialRecord::from_iter([("c".into(), AttrState::Unknown)])),
            @r#"in attribute `meta` on `User::"alice"`, type mismatch: partial record was expected to have type { "a" => (required) long, "b" => (optional) long }, but it states the undeclared attribute `c`"#
        );
        assert_snapshot!(
            err("name", PartialRecord::new()),
            @r#"in attribute `name` on `User::"alice"`, type mismatch: partial record was expected to have type string, but that type is not a record type"#
        );
    }

    #[test]
    fn invalid_partial_record_nested_value() {
        let err = validate_alice_attrs(PartialRecord::from_iter([(
            "meta".into(),
            AttrState::PartialRecord(PartialRecord::from_iter([(
                "a".into(),
                AttrState::Value(Value::from("not a long")),
            )])),
        )]))
        .unwrap_err();
        assert_matches!(
            err,
            EntityValidationError::Concrete(EntitySchemaConformanceError::TypeMismatch(_))
        );
    }

    #[test]
    fn valid_entity_with_nested_unknown_in_record_attr() {
        assert_matches!(
            validate_alice_attrs(PartialRecord::from_iter([
                ("name".into(), AttrState::Value(Value::from("Alice"))),
                (
                    "meta".into(),
                    AttrState::PartialRecord(PartialRecord::from_iter([
                        ("a".into(), AttrState::Present),
                        ("b".into(), AttrState::Value(Value::from(1))),
                    ])),
                ),
            ])),
            Ok(())
        );
    }
}

#[cfg(test)]
mod test_consistency {
    use cool_asserts::assert_matches;

    use crate::{
        ast::Entity,
        entities::{Entities, EntityJsonParser, TCComputation},
        extensions::Extensions,
        tpe::{
            self,
            entities::{PartialEntities, PartialEntity},
            value::{AttrState, PartialRecord},
        },
        validator::ValidatorSchema,
    };

    fn schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            "entity A { a: Bool } tags Long;",
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    #[track_caller]
    fn parse_concrete_json(entity_json: serde_json::Value) -> Entity {
        let eparser: EntityJsonParser<'_, '_> =
            EntityJsonParser::new(None, Extensions::all_available(), TCComputation::ComputeNow);
        eparser.single_from_json_value(entity_json).unwrap()
    }

    /// A concrete entity has closed attributes and tags. A partial entity parsed with the schema
    /// has closed attributes, filled in from the schema, but open tags.
    #[test]
    fn concrete_closed_partial_tags_open() {
        let json = serde_json::json!({
            "uid" : { "type" : "A", "id" : "foo", },
            "attrs": { "a": false },
            "tags" : { "t": 0 },
            "parents" : [],
        });
        let concrete = PartialEntity::from_entity(parse_concrete_json(json), &schema()).unwrap();
        let (attrs, tags) = (concrete.attrs().unwrap(), concrete.tags().unwrap());
        assert!(attrs.is_closed() && tags.is_closed());
        assert_eq!(tags.attr("t"), &AttrState::Value(0.into()));
        assert_eq!(tags.attr("other"), &AttrState::Absent);

        let partial = PartialEntities::from_json_value(
            serde_json::json!([{ "uid": {"type":"A","id":"foo"}, "attrs": {}, "tags": {} }]),
            &schema(),
        )
        .unwrap();
        let partial = partial.get(&r#"A::"foo""#.parse().unwrap()).unwrap();
        let (attrs, tags) = (partial.attrs().unwrap(), partial.tags().unwrap());
        assert!(attrs.is_closed());
        assert_eq!(attrs.attr("a"), &AttrState::Present);
        assert_eq!(attrs.attr("undeclared"), &AttrState::Absent);
        assert!(!tags.is_closed());
        assert_eq!(tags.attr("t"), &AttrState::Unknown);
    }

    /// Records in tag values are filled in from the tag type, but the tag keys stay open.
    #[test]
    fn record_tag_values_closed() {
        let schema = ValidatorSchema::from_cedarschema_str(
            "entity U tags { a: Long, b?: Long };",
            Extensions::all_available(),
        )
        .unwrap()
        .0;
        let e = PartialEntity::new(
            r#"U::"alice""#.parse().unwrap(),
            None,
            None,
            Some(PartialRecord::from_iter([(
                "t".into(),
                AttrState::PartialRecord(PartialRecord::from_iter([])),
            )])),
            &schema,
        )
        .unwrap();
        let tags = e.tags().unwrap();
        assert_eq!(tags.attr("other"), &AttrState::Unknown);
        assert_eq!(
            tags.attr("t"),
            &AttrState::PartialRecord(PartialRecord::closed([
                ("a".into(), AttrState::Present),
                ("b".into(), AttrState::Unknown),
            ]))
        );
    }

    #[test]
    fn consistent_eq_entity() {
        let entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let partial_entity = tpe::entities::parse_ejson(
            serde_json::from_value(entity_json.clone()).unwrap(),
            &schema(),
        )
        .unwrap();
        let entity = parse_concrete_json(entity_json);
        assert_matches!(partial_entity.check_consistency(&entity), Ok(()))
    }

    #[test]
    fn consistent_missing_attrs() {
        let partial_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let concrete_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let partial_entity = tpe::entities::parse_ejson(
            serde_json::from_value(partial_entity_json).unwrap(),
            &schema(),
        )
        .unwrap();
        let entity = parse_concrete_json(concrete_entity_json);
        assert_matches!(partial_entity.check_consistency(&entity), Ok(()))
    }

    #[test]
    fn consistent_missing_tags() {
        let partial_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let concrete_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let partial_entity = tpe::entities::parse_ejson(
            serde_json::from_value(partial_entity_json).unwrap(),
            &schema(),
        )
        .unwrap();
        let entity = parse_concrete_json(concrete_entity_json);
        assert_matches!(partial_entity.check_consistency(&entity), Ok(()))
    }

    #[test]
    fn consistent_missing_parents() {
        let partial_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
            }
        );
        let concrete_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let partial_entity = tpe::entities::parse_ejson(
            serde_json::from_value(partial_entity_json).unwrap(),
            &schema(),
        )
        .unwrap();
        let entity = parse_concrete_json(concrete_entity_json);
        assert_matches!(partial_entity.check_consistency(&entity), Ok(()))
    }

    #[test]
    fn not_consistent_different_attrs() {
        let partial_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": true },
            }
        );
        let concrete_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let partial_entity = tpe::entities::parse_ejson(
            serde_json::from_value(partial_entity_json).unwrap(),
            &schema(),
        )
        .unwrap();
        let entity = parse_concrete_json(concrete_entity_json);
        assert_matches!(
            partial_entity.check_consistency(&entity),
            Err(tpe::err::EntityConsistencyError::MismatchedAttribute(_))
        )
    }

    #[test]
    fn not_consistent_different_tags() {
        let partial_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "tags" : { "t": 1 },
            }
        );
        let concrete_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],
            }
        );
        let partial_entity = tpe::entities::parse_ejson(
            serde_json::from_value(partial_entity_json).unwrap(),
            &schema(),
        )
        .unwrap();
        let entity = parse_concrete_json(concrete_entity_json);
        assert_matches!(
            partial_entity.check_consistency(&entity),
            Err(tpe::err::EntityConsistencyError::MismatchedTag(_))
        )
    }

    #[test]
    fn not_consistent_different_parents() {
        let partial_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "parents" : [ {"type": "A", "id": "baz"} ],  // Different parent
            }
        );
        let concrete_entity_json = serde_json::json!(
            {
                "uid" : { "type" : "A", "id" : "foo", },
                "attrs": { "a": false },
                "tags" : { "t": 0 },
                "parents" : [ {"type": "A", "id": "bar"} ],  // Different parent
            }
        );
        let partial_entity = tpe::entities::parse_ejson(
            serde_json::from_value(partial_entity_json).unwrap(),
            &schema(),
        )
        .unwrap();
        let entity = parse_concrete_json(concrete_entity_json);
        assert_matches!(
            partial_entity.check_consistency(&entity),
            Err(tpe::err::EntityConsistencyError::MismatchedAncestor(_))
        )
    }

    #[test]
    fn not_consistent_missing_entity() {
        let partial_entity_json = serde_json::json!(
            [{ "uid" : { "type" : "A", "id" : "foo", }, }]
        );
        let partial_entities = PartialEntities::from_json_value(
            serde_json::from_value(partial_entity_json).unwrap(),
            &schema(),
        )
        .unwrap();
        let concrete_entities = Entities::new();
        assert_matches!(
            partial_entities.check_consistency(&concrete_entities),
            Err(tpe::err::EntitiesConsistencyError::MissingEntity(_))
        )
    }
}
