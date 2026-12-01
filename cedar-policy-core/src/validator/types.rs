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

//! Defines the type structure for typechecking and various utilities for
//! constructing and manipulating types.

mod capability;
pub use capability::*;
mod request_env;
use educe::Educe;
use nonempty::NonEmpty;
pub use request_env::*;

use itertools::Itertools;
use smol_str::SmolStr;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Display,
    sync::Arc,
};

use crate::{
    ast::{
        BorrowedRestrictedExpr, EntityType, EntityUID, Name, PartialValue, RestrictedExpr, Value,
    },
    entities::{
        conformance::typecheck_restricted_expr_against_schematype,
        AttributeType as CoreAttributeType, SchemaType as CoreSchemaType,
    },
    extensions::{ExtensionFunctionLookupError, Extensions},
    validator::{validation_errors::LubHelp, ValidationMode},
};

#[cfg(feature = "extended-schema")]
use crate::parser::Loc;

use super::schema::{ValidatorActionId, ValidatorEntityType, ValidatorSchema};

/// Types for boolean values
#[derive(Hash, Ord, PartialOrd, Eq, PartialEq, Debug, Clone)]
pub enum BoolType {
    /// Primitive boolean type.
    AnyBool,
    /// Singleton boolean type for `true` values.
    True,
    /// Singleton boolean type for `false` values.
    False,
}

/// The main type structure.
#[derive(Hash, Ord, PartialOrd, Eq, PartialEq, Debug, Clone)]
pub enum Type {
    /// Bottom type. Sub-type of all types.
    Never,

    /// Type of boolean values.
    Bool(BoolType),

    /// Primitive long type.
    Long,

    /// Primitive string type.
    String,

    /// Entity types
    Entity(EntityKind),

    /// The type of sets containing some type.
    Set {
        /// The type of the elements in the set, or None if it represents an
        /// arbitrary set type. This should only be None when the type is being
        /// used in a subtype comparison (commonly done through `expect_type` in
        /// `typecheck.rs`) or for error reporting through the `TypeError`
        /// structure.
        element_type: Option<Arc<Type>>,
    },

    /// A record type
    Record {
        /// The attributes that we know must exist (or may exist in the case of
        /// optional attributes) for a record with this type along with the
        /// types the attributes must have if they do exist.
        attrs: Attributes,
        /// Encodes whether the attributes for this record are open or closed.
        open_attributes: OpenTag,
    },

    /// Extension types
    ExtensionType {
        /// Name of the extension type
        name: Name,
    },
}

impl Type {
    /// Construct a singleton type, either `True` or `False` depending on `val`
    pub fn singleton_boolean(val: bool) -> Type {
        if val {
            Type::Bool(BoolType::True)
        } else {
            Type::Bool(BoolType::False)
        }
    }

    /// The Boolean type
    pub fn primitive_boolean() -> Type {
        Type::Bool(BoolType::AnyBool)
    }

    /// The Long (integer) type
    pub fn primitive_long() -> Type {
        Type::Long
    }

    /// The String type
    pub fn primitive_string() -> Type {
        Type::String
    }

    /// Construct a type for a literal EUID. This type will be a named entity
    /// type for the type of the [`EntityUID`].
    pub(crate) fn euid_literal(entity: &EntityUID, schema: &ValidatorSchema) -> Option<Type> {
        if entity.entity_type().is_action() {
            schema
                .get_action_id(entity)
                .map(Type::entity_reference_from_action_id)
        } else {
            schema
                .get_entity_type(entity.entity_type())
                .map(Type::entity_reference_from_entity_type)
        }
    }

    pub(crate) fn any_set() -> Type {
        Type::Set { element_type: None }
    }

    /// The Set type, with the element type `ety`
    pub fn set(ety: Arc<Type>) -> Type {
        Type::Set {
            element_type: Some(ety),
        }
    }

    pub(crate) fn any_record() -> Type {
        // OpenAttributes <: ClosedAttributes, so this makes `any_record` a
        // super type of all records.
        Type::record_with_attributes(None, OpenTag::OpenAttributes)
    }

    /// Record type with given attribute types, all required
    pub fn record_with_required_attributes(
        required_attrs: impl IntoIterator<Item = (SmolStr, Arc<Type>)>,
        open_attributes: OpenTag,
    ) -> Type {
        Type::Record {
            attrs: Attributes::with_required_attributes(required_attrs),
            open_attributes,
        }
    }

    /// Record type with given attribute types
    pub fn record_with_attributes(
        attrs: impl IntoIterator<Item = (SmolStr, AttributeType)>,
        open_attributes: OpenTag,
    ) -> Type {
        Type::Record {
            attrs: Attributes::with_attributes(attrs),
            open_attributes,
        }
    }

    pub(crate) fn entity_reference_from_entity_type(
        validator_entity_type: &ValidatorEntityType,
    ) -> Type {
        Type::named_entity_reference(validator_entity_type.name.clone())
    }

    pub(crate) fn entity_reference_from_action_id(validator_action_id: &ValidatorActionId) -> Type {
        Type::Entity(EntityKind::Entity(EntityLUB::single_entity(
            validator_action_id.name.entity_type().clone(),
        )))
    }

    pub(crate) fn named_entity_reference(name: EntityType) -> Type {
        Type::Entity(EntityKind::Entity(EntityLUB::single_entity(name)))
    }

    pub(crate) fn any_entity_reference() -> Type {
        Type::Entity(EntityKind::AnyEntity)
    }

    pub(crate) fn extension(name: Name) -> Type {
        Type::ExtensionType { name }
    }

    /// Implements a subtype relation for the type structure.
    pub(crate) fn is_subtype(ty0: &Type, ty1: &Type, mode: ValidationMode) -> bool {
        Type::is_subtype_memo(ty0, ty1, mode, &mut MemoSubtyping::default())
    }

    fn is_subtype_memo<'a>(
        ty0: &'a Type,
        ty1: &'a Type,
        mode: ValidationMode,
        memo: &mut MemoSubtyping<'a>,
    ) -> bool {
        match (ty0, ty1) {
            // Never is a subtype of every type.
            (Type::Never, _) => true,

            (Type::Bool(BoolType::True | BoolType::False), Type::Bool(BoolType::AnyBool)) => true,
            (Type::Bool(b0), Type::Bool(b1)) => b0 == b1,

            (Type::Long, Type::Long) => true,
            (Type::String, Type::String) => true,

            // A set type is a subtype other set type when its element type is a subtype.
            (
                Type::Set {
                    element_type: e_ty0,
                },
                Type::Set {
                    element_type: e_ty1,
                },
            ) => match (e_ty0, e_ty1) {
                (Some(e_ty0), Some(e_ty1)) => Type::is_subtype_memo(e_ty0, e_ty1, mode, memo),
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => true,
            },

            (
                Type::Record {
                    attrs: attrs0,
                    open_attributes: open0,
                },
                Type::Record {
                    attrs: attrs1,
                    open_attributes: open1,
                },
            ) => {
                // Closed attributes subtype open attributes. A record type with
                // open attributes may contain a value that is not in a record
                // type with closed attributes, so open attribute record types
                // can never subtype closed attribute record types.
                (!open0.is_open() || open1.is_open())
                // When `ty1` has open attributes, width subtyping applies since
                // there may be attributes in `ty0` that are not listed in
                // `ty1`.  When `ty1` is closed, a subtype of `ty1` may not have
                // any attributes that are not listed in `ty1`, so we apply
                // depth subtyping only. We apply this same restriction in
                // strict mode, i.e., strict mode applies depth subtyping but
                // not width subtyping.
                    && ((open1.is_open() && !mode.is_strict() && attrs0.is_subtype_memo( attrs1, mode, memo))
                        || attrs0.is_subtype_depth_only( attrs1, mode, memo))
            }

            (Type::Entity(e0), Type::Entity(e1)) => EntityKind::is_subtype(e0, e1, mode),

            // Subtypes between extension types only occurs when the extension
            // types are the same.
            (Type::ExtensionType { .. }, Type::ExtensionType { .. }) => ty0 == ty1,

            // If none of the above apply, then ty0 is not a subtype of ty1.
            (
                Type::Long
                | Type::String
                | Type::Bool(..)
                | Type::Entity(..)
                | Type::Set { .. }
                | Type::Record { .. }
                | Type::ExtensionType { .. },
                _,
            ) => false,
        }
    }

    /// Compute the least upper bound of two types. This is a type such that each
    /// type is a subtype of the least upper bound.
    pub(crate) fn least_upper_bound(
        ty0: &Type,
        ty1: &Type,
        mode: ValidationMode,
    ) -> Result<Type, LubHelp> {
        Type::least_upper_bound_memo(ty0, ty1, mode, &mut MemoSubtyping::default())
    }

    fn least_upper_bound_memo<'a>(
        ty0: &'a Type,
        ty1: &'a Type,
        mode: ValidationMode,
        memo: &mut MemoSubtyping<'a>,
    ) -> Result<Type, LubHelp> {
        match (ty0, ty1) {
            _ if Type::is_subtype_memo(ty0, ty1, mode, memo) => Ok(ty1.clone()),
            _ if Type::is_subtype_memo(ty1, ty0, mode, memo) => Ok(ty0.clone()),

            (Type::Bool(_), Type::Bool(_)) => Ok(Type::primitive_boolean()),

            // `None` as an element type represents the top type for the set
            // element, so every other set is a subtype of set<None>, making a
            // least upper bound containing set<None> and another set type
            // equal to set<None>. This case should be impossible due to the
            // subtype checks in the first two match cases, but we handle it
            // explicitly as an alternative to panicking if it occurs.
            (Type::Set { element_type: None }, Type::Set { .. })
            | (Type::Set { .. }, Type::Set { element_type: None }) => {
                Ok(Type::Set { element_type: None })
            }

            // The least upper bound of two set types is a set with
            // an element type that is the element type least upper bound.
            (
                Type::Set {
                    element_type: Some(te0),
                },
                Type::Set {
                    element_type: Some(te1),
                },
            ) => Ok(Type::set(
                Type::least_upper_bound_memo(te0, te1, mode, memo)?.into(),
            )),

            (
                Type::Record {
                    attrs: attrs0,
                    open_attributes: open0,
                },
                Type::Record {
                    attrs: attrs1,
                    open_attributes: open1,
                },
            ) => {
                let attrs = Attributes::least_upper_bound(attrs0, attrs1, mode, memo)?;

                // Even though this function will never be called when the
                // records are in a subtype relation, it is still possible that
                // the LUB attribute set is the same the attribute key sets for
                // `ty0` and `ty1`. This occurs when `ty0` and `ty1` have
                // identical attribute keys sets with all corresponding
                // attributes having a LUB while at least one pair of
                // corresponding attributes is not in a subtype relation.
                // E.g., Given `{a: true}` and `{a: false}`, the LUB is `{a: bool}`,
                // and we know that `a` is the only attribute for this (closed)
                // record even though neither is subtype of the other.
                let open_attributes = if open0.is_open()
                    || open1.is_open()
                    || (!mode.is_strict() // In strict mode we know the key sets must be equal if a LUB exists, so we skip this check.
                        && attrs.keys().collect::<BTreeSet<_>>()
                            != (attrs0.keys().chain(attrs1.keys()).collect::<BTreeSet<_>>()))
                {
                    OpenTag::OpenAttributes
                } else {
                    OpenTag::ClosedAttributes
                };
                Ok(Type::Record {
                    attrs,
                    open_attributes,
                })
            }

            (Type::Entity(e0), Type::Entity(e1)) => {
                Ok(Type::Entity(EntityKind::least_upper_bound(e0, e1, mode)?))
            }

            (Type::Entity(_), Type::Record { .. }) | (Type::Record { .. }, Type::Entity(_)) => {
                Err(LubHelp::EntityRecord)
            }
            _ => Err(LubHelp::None),
        }
    }

    // Return `true` if the parameter types are definitely disjoint, i.e., there
    // are no values which inhabit both types. It is tempting to say that types
    // are disjoint if neither is a subtype of the other, but this would be
    // incorrect for set types where the set can be empty.  set<int> and
    // set<bool> would then be considered disjoint, but both are inhabited by
    // the empty set. This function could safely decide that more types are
    // disjoint than it currently does, e.g., it is correct to say `long` and
    // `bool` are disjoint, but it is also safe to conservatively approximate
    // this function by deciding that fewer types are disjoint than are in
    // reality. Declaring types disjoint when they are not disjoint would, on
    // the other hand, cause soundness errors in the typechecker.
    pub(crate) fn are_types_disjoint(ty1: &Type, ty2: &Type) -> bool {
        match (ty1, ty2) {
            (Type::Entity(k1), Type::Entity(k2)) => {
                if let (Some(lub1), Some(lub2)) = (k1.as_entity_lub(), k2.as_entity_lub()) {
                    // Entity types least-upper-bounds that have no entity types in
                    // common, are disjoint types.
                    // Entity types least-upper-bounds that have entity types in
                    // common, are not disjoint types.
                    lub1.is_disjoint(lub2)
                } else {
                    false // conservatively false, not promising disjointness; see notes on this function
                }
            }
            _ => false, // conservatively false, not promising disjointness; see notes on this function
        }
    }

    /// Given a list of types, compute the least upper bound of all types in the
    /// list. The least upper bound of an empty list is Never.
    pub(crate) fn reduce_to_least_upper_bound<'a>(
        tys: impl IntoIterator<Item = &'a Type>,
        mode: ValidationMode,
    ) -> Result<Type, LubHelp> {
        tys.into_iter().try_fold(Type::Never, |lub, next| {
            Type::least_upper_bound(&lub, next, mode)
        })
    }

    /// Get the type of the specified attribute of an entity or record type,
    /// if it is known.
    ///
    /// - If `ty` is not an entity or record type, returns `None`.
    /// - If the attribute is known to not exist on `ty`, returns `None`.
    /// - If the attribute is known to be optional on `ty`, returns `Some` with
    ///   the type.
    ///   (Note that [`AttributeType`] contains an `is_required` flag, so you can
    ///   distinguish this case.)
    /// - If the attribute may exist, but multiple types are possible for the
    ///   attribute (e.g., `AnyEntity`), returns `None`.
    pub(crate) fn lookup_attribute_type(
        schema: &ValidatorSchema,
        ty: &Type,
        attr: &str,
    ) -> Option<AttributeType> {
        match ty {
            Type::Record { attrs, .. } => attrs.get_attr(attr).cloned(),
            Type::Entity(e) => e.get_attr(schema, attr),
            _ => None,
        }
    }

    /// Get all statically known attributes of an entity or record type.
    /// Returns an empty vector if there are no declared attributes or the type
    /// is not an entity or record type.
    pub fn all_attributes(&self, schema: &ValidatorSchema) -> Attributes {
        match self {
            Type::Entity(e) => e.all_known_attrs(schema),
            Type::Record { attrs, .. } => attrs.clone(),
            _ => Attributes::with_attributes(None),
        }
    }

    /// Return true if the Type `ty` could possibly contain the attribute
    /// `attr`. Record and entity types can contain attributes, so we check if
    /// the type can contain the specific attribute. Other types cannot have
    /// attributes, so we return false.
    pub(crate) fn may_have_attr(schema: &ValidatorSchema, ty: &Type, attr: &str) -> bool {
        match ty {
            // Never, being the bottom type, is a subtype of Entity and Record, so
            // it could have any attributes.
            Type::Never => true,
            // An Entity might have an open attributes record, in which
            // case it could have any attribute.
            Type::Entity(k) if k.has_open_attributes_record(schema) => true,
            // It doesn't have an open attributes record, so we know that an
            // attribute may not exist if it is not explicitly listed in the
            // type. For an entity, we look this up in the schema.  For an
            // entity least upper bound resulting from multiple entity
            // types, the type might have the attribute if any of the
            // constituent entity types have the attribute in the schema.
            Type::Entity(EntityKind::Entity(entity_lub)) => {
                entity_lub.lub_elements.iter().any(|entity| {
                    schema
                        .get_entity_type(entity)
                        .is_some_and(|entity_type| entity_type.attr(attr).is_some())
                })
            }
            // A record will have an attribute if the attribute is in its
            // attributes map. Records computed as a LUB may have an open
            // attributes record, but that is handled by the first match case.
            Type::Record {
                attrs,
                open_attributes,
            } => open_attributes.is_open() || attrs.get_attr(attr).is_some(),
            // `AnyEntity` is handled by the open-attribute match case.
            // No other types may have attributes.
            _ => false,
        }
    }

    /// Get `self` as a specific entity type (or set of types in permissive
    /// validation). Returns `None` for non-entity types and for `AnyEntity`.
    pub(crate) fn as_entity_lub(&self) -> Option<&EntityLUB> {
        match &self {
            Type::Entity(entity_kind) => entity_kind.as_entity_lub(),
            _ => None,
        }
    }

    /// Get `self` as a specific entity type, or, if `self` is a set, then the
    /// element type as an entity type.  Returns `None` if `self` is neither an
    /// entity or set of entity, and for `AnyEntity`.
    pub(crate) fn as_set_or_entity_lub(&self) -> Option<&EntityLUB> {
        match self {
            Type::Set {
                element_type: Some(element_type),
            } => element_type.as_entity_lub(),
            _ => self.as_entity_lub(),
        }
    }

    /// Are all entity types that a value of type `ty` could have declared as
    /// entity types in `schema`? Returns `true` for non-entity types.
    ///
    /// This is `false` for action entity types, which are declared as actions
    /// rather than as entity types, so `may_have_attr` and `may_have_tags`
    /// report them as having no attributes and no tags.
    #[cfg(feature = "tpe")]
    pub(crate) fn has_declared_entity_types(schema: &ValidatorSchema, ty: &Type) -> bool {
        match ty {
            Type::Entity(EntityKind::Entity(entity_lub)) => entity_lub
                .iter()
                .all(|entity| schema.get_entity_type(entity).is_some()),
            _ => true,
        }
    }

    /// Could a value of type `ty` have any tags, according to `schema`?
    ///
    /// Returns `false` only when `ty` is an entity type and none of the entity
    /// types it could be declare tags in the schema. Entity types missing from
    /// the schema count as declaring no tags, so callers that don't want to
    /// rely on that should also check [`Type::has_declared_entity_types`].
    #[cfg(feature = "tpe")]
    pub(crate) fn may_have_tags(schema: &ValidatorSchema, ty: &Type) -> bool {
        match ty {
            Type::Entity(EntityKind::Entity(entity_lub)) => {
                entity_lub.lub_elements.iter().any(|entity| {
                    schema
                        .get_entity_type(entity)
                        .is_some_and(|entity_type| entity_type.tag_type().is_some())
                })
            }
            // Non-entity types cannot have tags, but `hasTag` is only
            // well-typed on entities, so this case is not expected. The safe
            // behavior is to assume they might have tags.
            _ => true,
        }
    }

    /// Is this validator type "consistent with" the given Core `SchemaType`.
    /// Meaning, is there at least some value that could have this `SchemaType` and
    /// this validator type simultaneously.
    pub(crate) fn is_consistent_with(&self, core_type: &CoreSchemaType) -> bool {
        self.is_consistent_with_memo(core_type, &mut HashMap::new())
    }

    fn is_consistent_with_memo<'a>(
        &'a self,
        core_type: &'a CoreSchemaType,
        memo: &mut HashMap<(RecordId<'a>, OpenTag, CoreRecordId<'a>, bool), bool>,
    ) -> bool {
        match core_type {
            CoreSchemaType::Bool => matches!(self, Type::Bool(_)),
            CoreSchemaType::Long => matches!(self, Type::Long),
            CoreSchemaType::String => matches!(self, Type::String),
            CoreSchemaType::Set { element_ty } => {
                matches!(self, Type::Set { element_type: Some(element_type) } if element_type.is_consistent_with_memo(element_ty, memo))
            }
            CoreSchemaType::EmptySet => {
                // for any given validator Set type, there is some value (namely, the empty set)
                // that could have the EmptySet CoreSchemaType and that validator Set type.
                matches!(self, Type::Set { .. })
            }
            CoreSchemaType::Record {
                attrs: core_attrs,
                open_attrs: core_open,
            } => match self {
                Type::Record {
                    attrs: self_attrs,
                    open_attributes: self_open,
                } => {
                    let key = (self_attrs.id(), *self_open, ByRef(core_attrs), *core_open);
                    if let Some(result) = memo.get(&key) {
                        return *result;
                    }
                    let result = core_attrs.iter().all(|(k, core_attr_ty)| {
                        match self_attrs.get_attr(k) {
                            Some(self_attr_ty) => {
                                // both have the attribute, doesn't matter
                                // if one or both consider it required or
                                // optional
                                self_attr_ty
                                    .attr_type
                                    .is_consistent_with_memo(core_attr_ty.schema_type(), memo)
                            }
                            None => {
                                // core_attrs has the attribute, self_attrs does not.
                                // if required in core_attrs, incompatible.
                                // otherwise fine
                                !core_attr_ty.is_required() || self_open.is_open()
                            }
                        }
                    }) && self_attrs.iter().all(|(k, self_attr_ty)| {
                        match core_attrs.get(k) {
                            Some(core_attr_ty) => {
                                // both have the attribute, doesn't matter
                                // if one or both consider it required or
                                // optional
                                self_attr_ty
                                    .attr_type
                                    .is_consistent_with_memo(core_attr_ty.schema_type(), memo)
                            }
                            None => {
                                // self_attrs has the attribute, core_attrs does not.
                                // if required in self_attrs, incompatible.
                                // otherwise fine
                                !self_attr_ty.is_required || *core_open
                            }
                        }
                    });
                    memo.insert(key, result);
                    result
                }
                _ => false,
            },
            CoreSchemaType::Entity { ty: concrete_name } => match self {
                Type::Entity(kind) => match kind {
                    EntityKind::Entity(lub) => lub.lub_elements.iter().any(|n| n == concrete_name),
                    EntityKind::AnyEntity => true,
                },
                _ => false,
            },
            CoreSchemaType::Extension { name } => {
                matches!(self, Type::ExtensionType { name: n } if name == n)
            }
        }
    }

    /// Does the given `PartialValue` have this validator type?
    ///
    /// If the `PartialValue` is a residual with not enough information to
    /// determine conclusively that it either does or does not typecheck (i.e.,
    /// it does typecheck for some permissible substitutions of the unknowns,
    /// but does not typecheck for other permissible substitutions), this is
    /// reported as an error.
    ///
    /// TODO(#437): Handling of `Unknown`s is not yet complete and doesn't
    /// properly behave according to the above description, as of this writing.
    pub(crate) fn typecheck_partial_value(
        &self,
        value: &PartialValue,
        extensions: &Extensions<'_>,
    ) -> Result<bool, ExtensionFunctionLookupError> {
        match value {
            PartialValue::Value(value) => self.typecheck_value(value, extensions),
            PartialValue::Residual(expr) => match BorrowedRestrictedExpr::new(expr) {
                Ok(rexpr) => self.typecheck_restricted_expr(rexpr, extensions),
                Err(_) => Ok(false), // TODO(#437): instead of just reporting typecheck fails for all nontrivial residuals, we should do something more intelligent
            },
        }
    }

    /// Does the given `Value` have this validator type?
    pub(crate) fn typecheck_value(
        &self,
        value: &Value,
        extensions: &Extensions<'_>,
    ) -> Result<bool, ExtensionFunctionLookupError> {
        // we accept the overhead of cloning the `Value` and converting to
        // `RestrictedExpr` in order to improve code reuse and maintainability
        let rexpr = RestrictedExpr::from(value.clone());
        self.typecheck_restricted_expr(rexpr.as_borrowed(), extensions)
    }

    /// Does the given `BorrowedRestrictedExpr` have this validator type?
    ///
    /// TODO(#437): Handling of restricted exprs containing `Unknown`s is not
    /// yet complete or correct, as of this writing.
    pub(crate) fn typecheck_restricted_expr(
        &self,
        restricted_expr: BorrowedRestrictedExpr<'_>,
        extensions: &Extensions<'_>,
    ) -> Result<bool, ExtensionFunctionLookupError> {
        match self {
            Type::Never => Ok(false), // no expr has type Never
            Type::Bool(BoolType::AnyBool) => Ok(restricted_expr.as_bool().is_some()),
            Type::Bool(BoolType::True) => Ok(restricted_expr.as_bool() == Some(true)),
            Type::Bool(BoolType::False) => Ok(restricted_expr.as_bool() == Some(false)),
            Type::Long => Ok(restricted_expr.as_long().is_some()),
            Type::String => Ok(restricted_expr.as_string().is_some()),
            Type::Set { element_type: None } => Ok(restricted_expr.as_set_elements().is_some()),
            Type::Set {
                element_type: Some(el_type),
            } => match restricted_expr.as_set_elements() {
                Some(elts) => {
                    for elt in elts {
                        if !el_type.typecheck_restricted_expr(elt, extensions)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                None => Ok(false),
            },
            Type::Entity(EntityKind::Entity(lub)) => match restricted_expr.as_euid() {
                Some(euid) => Ok(lub.contains(euid.entity_type())),
                None => Ok(false),
            },
            Type::Entity(EntityKind::AnyEntity) => Ok(restricted_expr.as_euid().is_some()),
            Type::Record {
                attrs,
                open_attributes,
            } => match restricted_expr.as_record_pairs() {
                Some(pairs) => {
                    let record: HashMap<_, BorrowedRestrictedExpr<'_>> = pairs.collect();
                    for (k, attr_val) in &record {
                        match attrs.get_attr(k) {
                            Some(attr_ty) => {
                                if !attr_ty
                                    .attr_type
                                    .typecheck_restricted_expr(attr_val.to_owned(), extensions)?
                                {
                                    return Ok(false);
                                }
                            }
                            None => {
                                if open_attributes != &OpenTag::OpenAttributes {
                                    // the restricted expr has an attribute not
                                    // listed in the Type, and the Type doesn't
                                    // have open attributes
                                    return Ok(false);
                                }
                            }
                        }
                    }
                    // we've now checked that all of the attrs in `restricted_expr` are OK and have the right types.
                    // what remains is making sure that all the required attrs are actually in `restricted_expr`
                    for (k, attr_ty) in attrs.iter() {
                        if attr_ty.is_required && !record.contains_key(k) {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                None => Ok(false),
            },
            Type::ExtensionType { name } => match restricted_expr.as_extn_fn_call() {
                Some((fn_name, args)) => {
                    let func = extensions.func(fn_name)?;
                    match func.return_type() {
                        Some(CoreSchemaType::Extension { name: actual_name }) => {
                            if actual_name != name {
                                return Ok(false);
                            }
                        }
                        _ => return Ok(false),
                    }
                    for (actual_arg, expected_arg_ty) in args.zip(func.arg_types()) {
                        if typecheck_restricted_expr_against_schematype(
                            actual_arg,
                            expected_arg_ty,
                            extensions,
                        )
                        .is_err()
                        {
                            return Ok(false);
                        }
                    }
                    // if we got here, then the return type and arg types typecheck
                    Ok(true)
                }
                None => Ok(false), // no other kinds of restricted expr (other than fn calls) can produce extension-typed values
            },
        }
    }

    /// Returns `true` when the type is a type of an entity
    #[cfg(feature = "entity-manifest")]
    pub(crate) fn is_entity_type(&self) -> bool {
        matches!(
            self,
            Type::Entity(EntityKind::Entity(_)) | Type::Entity(EntityKind::AnyEntity)
        )
    }

    /// Check if a string is a primitive
    #[cfg(feature = "extended-schema")]
    pub(crate) fn is_primitive(s: &str) -> bool {
        matches!(s, "Bool" | "Long" | "String")
    }
}

impl Display for Type {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Type::Never => write!(f, "__cedar::internal::Never"),
            Type::Bool(BoolType::True) => write!(f, "__cedar::internal::True"),
            Type::Bool(BoolType::False) => write!(f, "__cedar::internal::False"),
            Type::Bool(BoolType::AnyBool) => write!(f, "Bool"),
            Type::Long => write!(f, "Long"),
            Type::String => write!(f, "String"),
            Type::Set { element_type } => match element_type {
                Some(element_type) => write!(f, "Set<{element_type}>"),
                None => write!(f, "Set<__cedar::internal::Any>"),
            },
            Type::Entity(EntityKind::AnyEntity) => {
                write!(f, "__cedar::internal::AnyEntity")
            }
            Type::Entity(EntityKind::Entity(elub)) => match elub.get_single_entity() {
                Some(e) => write!(f, "{e}"),
                None => write!(
                    f,
                    "__cedar::internal::Union<{}>",
                    elub.iter().map(ToString::to_string).join(", ")
                ),
            },
            Type::Record {
                attrs,
                open_attributes,
            } => {
                if open_attributes.is_open() {
                    write!(f, "__cedar::internal::OpenRecord")?;
                }
                write!(f, "{{")?;
                for (name, ty) in attrs.iter() {
                    write!(f, "{name}")?;
                    if !ty.is_required() {
                        write!(f, "?")?;
                    }
                    write!(f, ": ")?;
                    ty.display_type(f)?;
                    write!(f, ",")?;
                }
                write!(f, "}}")
            }
            Type::ExtensionType { name } => write!(f, "{name}"),
        }
    }
}

impl TryFrom<Type> for CoreSchemaType {
    type Error = String;
    fn try_from(ty: Type) -> Result<CoreSchemaType, String> {
        ty.to_core_schema_type()
    }
}

impl Type {
    /// Convert to a [`CoreSchemaType`] with the same sharing.
    ///
    /// # Errors
    ///
    /// If `self` contains `Never`, `AnyEntity`, or a LUB of several entity types.
    pub(crate) fn to_core_schema_type(&self) -> Result<CoreSchemaType, String> {
        Type::to_core_schema_type_memo(self, &mut HashMap::new())
    }

    fn to_core_schema_type_memo<'a>(
        ty: &'a Type,
        memo: &mut HashMap<(RecordId<'a>, OpenTag), Arc<CoreSchemaType>>,
    ) -> Result<CoreSchemaType, String> {
        match ty {
            Type::Never => Err("'Never' type is not representable in core::SchemaType".into()),
            Type::Bool(_) => Ok(CoreSchemaType::Bool),
            Type::Long => Ok(CoreSchemaType::Long),
            Type::String => Ok(CoreSchemaType::String),
            Type::Set {
                element_type: Some(element_type),
            } => Ok(CoreSchemaType::Set {
                // Cloning a record copies its map of `Arc`s, not its expansion.
                element_ty: Box::new(Arc::unwrap_or_clone(Type::to_core_schema_type_shared(
                    element_type,
                    memo,
                )?)),
            }),
            Type::Set { element_type: None } => Ok(CoreSchemaType::EmptySet),
            Type::Entity(kind @ EntityKind::AnyEntity) => Err(format!(
                "any-entity type is not representable in core::SchemaType: {kind:?}"
            )),
            Type::Record {
                attrs,
                open_attributes,
            } => Ok(CoreSchemaType::Record {
                attrs: {
                    attrs
                        .iter()
                        .map(|(k, v)| {
                            let schema_type = Type::to_core_schema_type_shared(&v.attr_type, memo)?;
                            Ok((
                                k.clone(),
                                CoreAttributeType {
                                    attr_type: schema_type,
                                    required: v.is_required,
                                },
                            ))
                        })
                        .collect::<Result<_, String>>()?
                },
                open_attrs: open_attributes.is_open(),
            }),
            Type::Entity(EntityKind::Entity(lub)) => match lub.get_single_entity() {
                Some(name) => Ok(CoreSchemaType::Entity { ty: name.clone() }),
                None => Err(
                    "non-singleton LUB type is not representable in core::SchemaType".to_string(),
                ),
            },
            Type::ExtensionType { name } => Ok(CoreSchemaType::Extension { name: name.clone() }),
        }
    }

    fn to_core_schema_type_shared<'a>(
        ty: &'a Type,
        memo: &mut HashMap<(RecordId<'a>, OpenTag), Arc<CoreSchemaType>>,
    ) -> Result<Arc<CoreSchemaType>, String> {
        match ty {
            Type::Record {
                attrs,
                open_attributes,
            } => {
                let key = (attrs.id(), *open_attributes);
                if let Some(converted) = memo.get(&key) {
                    return Ok(Arc::clone(converted));
                }
                let converted = Arc::new(Type::to_core_schema_type_memo(ty, memo)?);
                memo.insert(key, Arc::clone(&converted));
                Ok(converted)
            }
            _ => Type::to_core_schema_type_memo(ty, memo).map(Arc::new),
        }
    }
}

/// Represents the least upper bound of multiple entity types. This can be used
/// to represent the least upper bound of a single entity type, in which case it
/// is exactly that entity type.
#[derive(Hash, Ord, PartialOrd, Eq, PartialEq, Debug, Clone)]
pub struct EntityLUB {
    /// We store `EntityType` here because these are entity types.
    /// As of this writing, `EntityType` is backed by `Name` (rather than
    /// `InternalName`), so this excludes entity types containing `__cedar`.
    /// As of this writing, there are no valid entity types that contain
    /// `__cedar`.
    /// If that changes in the future, we will have to change this here to
    /// `InternalName`, or change `EntityType` to be backed by `InternalName`
    /// instead of `Name`.
    ///
    /// This is stored as a `NonEmpty` so that we avoid any heap allocation in the singleton case,
    /// which is the only possible case in strict validation. This is less efficient for permissive
    /// mode, but we are optimizing for strict as it is the only stable version of validation.
    ///
    /// INVARIANT: `lub_elements` is a sorted list without duplicates. This invariant only impacts
    /// correctness for permissive validation. In strict validation this always has exactly one
    /// element, satisfying the invariant.
    lub_elements: NonEmpty<EntityType>,
}

impl EntityLUB {
    /// Create a least upper bound of a single entity type. This is the same as
    /// just that entity type.
    pub fn single_entity(entity_type_name: EntityType) -> Self {
        Self {
            lub_elements: NonEmpty::singleton(entity_type_name),
        }
    }

    /// Check if this LUB is a singleton, and if so, return a reference to its entity type
    pub fn get_single_entity(&self) -> Option<&EntityType> {
        if self.lub_elements.len() == 1 {
            Some(self.lub_elements.first())
        } else {
            None
        }
    }

    /// Like `get_single_entity()`, but consumes the [`EntityLUB`] and produces an
    /// owned entity type name
    pub fn into_single_entity(self) -> Option<EntityType> {
        if self.lub_elements.len() == 1 {
            Some(self.lub_elements.head)
        } else {
            None
        }
    }

    /// Check if the entity least upper bound is a subtype of another. This is
    /// the case when the entity types in the least upper bound are a subset of
    /// the entity types in the other.
    fn is_subtype(&self, other: &EntityLUB) -> bool {
        self.lub_elements
            .iter()
            .all(|e| other.lub_elements.contains(e))
    }

    /// Retrieve the attributes and their types. If this is a single entity type,
    /// then return exactly the attributes stored in schema for that entity
    /// type. Otherwise, retrieve all attribute maps for all entities in the
    /// least upper bound and compute the least upper bound of these maps. This
    /// will keep only the common attributes with a type that is the least upper
    /// bound of the all the attribute type.
    fn get_attribute_types(&self, schema: &ValidatorSchema) -> Attributes {
        let lub_element_attributes = self.lub_elements.as_ref().map(|name| {
            schema
                .get_entity_type(name)
                .map(ValidatorEntityType::attributes)
                .cloned()
                .unwrap_or_else(|| Attributes::with_attributes(None))
        });

        lub_element_attributes
            .tail
            .into_iter()
            .fold(lub_element_attributes.head, |acc, elem| {
                // Use the permissive version of least upper bound here for two
                // reasons. First, when in permissive mode, the attributes least
                // upper bound can never fail. We could call the main lub function
                // with an unwrap, but this avoids a chance at a panic. Second, when
                // in strict mode, an entity LUB will only ever have a single
                // element, so that LUB can never fail, and the strict
                // attributes lub is the same as permissive if there is only one
                // attribute.
                Attributes::permissive_least_upper_bound(&acc, &elem)
            })
    }

    /// Generate the least upper bound of this [`EntityLUB`] and another. This
    /// returns an [`EntityLUB`] for the union of the entity types in both argument
    /// LUBs. The attributes of the LUB are not computed.
    pub(crate) fn least_upper_bound(&self, other: &EntityLUB) -> EntityLUB {
        // We could have a fast-path for a reflexive singleton lub, the only possible case in strict
        // validation, but we actually never reach this case because `Type::least_upper_bound` first
        // checks for subtyping before computing the least upper bound.
        #[expect(
            clippy::unwrap_used,
            reason = "`chain` of two nonempty is nonempty, even after `unique`"
        )]
        EntityLUB {
            lub_elements: NonEmpty::collect(
                self.lub_elements
                    .iter()
                    .chain(&other.lub_elements)
                    .sorted()
                    .dedup()
                    .cloned(),
            )
            .unwrap(),
        }
    }

    /// Return true if the set of entity types composing this [`EntityLUB`] is
    /// disjoint from the entity types composing another [`EntityLUB`].
    pub(crate) fn is_disjoint(&self, other: &EntityLUB) -> bool {
        self.lub_elements
            .iter()
            .all(|e| !other.lub_elements.contains(e))
    }

    /// Return true if the given entity type [`Name`] is in the set of entity
    /// types comprising this [`EntityLUB`].
    pub(crate) fn contains(&self, ty: &EntityType) -> bool {
        self.lub_elements.contains(ty)
    }

    /// An iterator over the entity type [`Name`]s in the set of entity types
    /// comprising this [`EntityLUB`].
    pub(crate) fn iter(&self) -> impl Iterator<Item = &EntityType> {
        self.lub_elements.iter()
    }

    // Check if this [`EntityLUB`] contains a particular entity type.
    pub(crate) fn contains_entity_type(&self, ety: &EntityType) -> bool {
        self.lub_elements.contains(ety)
    }
}

/// Represents the attributes of a record or entity type. Each attribute has an
/// identifier, a flag indicating weather it is required, and a type.
#[derive(Debug, Clone, Default)]
pub struct Attributes {
    /// Attributes map
    attrs: Arc<BTreeMap<SmolStr, AttributeType>>,
}

impl Attributes {
    /// Construct an [`Attributes`] with some required attributes.
    pub fn with_required_attributes(
        required_attrs: impl IntoIterator<Item = (SmolStr, Arc<Type>)>,
    ) -> Self {
        Self::with_attributes(
            required_attrs
                .into_iter()
                .map(|(attr, ty)| (attr, AttributeType::required_attribute(ty))),
        )
    }

    /// Construct a [`Attributes`] with some attributes that may be required or
    /// optional.
    pub fn with_attributes(attrs: impl IntoIterator<Item = (SmolStr, AttributeType)>) -> Self {
        Self {
            attrs: attrs.into_iter().collect::<BTreeMap<_, _>>().into(),
        }
    }

    /// Iterate over the attributes of this record with their types
    pub fn iter(&self) -> impl Iterator<Item = (&SmolStr, &AttributeType)> {
        self.attrs.iter()
    }

    /// Iterate over the attribute names of this record
    pub fn keys(&self) -> impl Iterator<Item = &SmolStr> {
        self.attrs.keys()
    }

    /// Get the `AttributeType` of the given attribute, or `None` if the
    /// attribute is not in the record or entity
    pub fn get_attr(&self, attr: &str) -> Option<&AttributeType> {
        self.attrs.get(attr)
    }

    /// Identifies this attribute map by address, so only clones sharing the
    /// same `Arc` have equal ids.
    pub fn id(&self) -> RecordId<'_> {
        RecordId(ByRef(self.attrs.as_ref()))
    }

    fn is_subtype_memo<'a>(
        &'a self,
        other: &'a Attributes,
        mode: ValidationMode,
        memo: &mut MemoSubtyping<'a>,
    ) -> bool {
        // Subtyping is reflexive.
        if Arc::ptr_eq(&self.attrs, &other.attrs) {
            return true;
        }
        let key = (self.id(), other.id());
        if let Some(result) = memo.subtype.get(&key) {
            return *result;
        }
        // For a one record type to subtype another, all the attributes of the
        // second must be present in the first, and each attribute types must
        // subtype the corresponding attribute type. If an attribute in the
        // first is not required (optional), then that attribute must also be
        // optional in the second.
        let result = other.attrs.iter().all(|(k, other_ty)| {
            self.attrs
                .get(k)
                .map(|self_ty| AttributeType::is_subtype(self_ty, other_ty, mode, memo))
                .unwrap_or(false)
        });
        memo.subtype.insert(key, result);
        result
    }

    // Determine if the attributes subtype while only allowing for depth
    // subtyping. This forbids width subtyping, so there may not be attributes
    // present in the subtype that do not exist in the super type.
    fn is_subtype_depth_only<'a>(
        &'a self,
        other: &'a Attributes,
        mode: ValidationMode,
        memo: &mut MemoSubtyping<'a>,
    ) -> bool {
        other.attrs.len() == self.attrs.len() && self.is_subtype_memo(other, mode, memo)
    }

    fn least_upper_bound<'a>(
        attrs0: &'a Attributes,
        attrs1: &'a Attributes,
        mode: ValidationMode,
        memo: &mut MemoSubtyping<'a>,
    ) -> Result<Attributes, LubHelp> {
        let key = (attrs0.id(), attrs1.id());
        if let Some(result) = memo.lub.get(&key) {
            return result.clone();
        }
        let result = if mode.is_strict() {
            Self::strict_least_upper_bound(attrs0, attrs1, memo)
        } else {
            Ok(Self::permissive_least_upper_bound_memo(
                attrs0, attrs1, memo,
            ))
        };
        memo.lub.insert(key, result.clone());
        result
    }

    fn attributes_lub_iter<'a, 'm>(
        attrs0: &'a Attributes,
        attrs1: &'a Attributes,
        mode: ValidationMode,
        memo: &'m mut MemoSubtyping<'a>,
    ) -> impl Iterator<Item = Result<(&'a SmolStr, AttributeType), LubHelp>> + 'm {
        attrs0.attrs.iter().map(move |(attr, ty0)| {
            let ty1 = attrs1.attrs.get(attr).ok_or(LubHelp::RecordWidth)?;
            Ok((
                attr,
                AttributeType::least_upper_bound(ty0, ty1, mode, memo)?,
            ))
        })
    }

    fn strict_least_upper_bound<'a>(
        attrs0: &'a Attributes,
        attrs1: &'a Attributes,
        memo: &mut MemoSubtyping<'a>,
    ) -> Result<Attributes, LubHelp> {
        if attrs0.attrs.len() != attrs1.attrs.len() {
            return Err(LubHelp::RecordWidth);
        }
        Self::attributes_lub_iter(attrs0, attrs1, ValidationMode::Strict, memo)
            .map(|r| r.map(|(k, v)| (k.clone(), v)))
            .collect::<Result<Vec<_>, _>>()
            .map(Attributes::with_attributes)
    }

    pub(crate) fn permissive_least_upper_bound(
        attrs0: &Attributes,
        attrs1: &Attributes,
    ) -> Attributes {
        Self::permissive_least_upper_bound_memo(attrs0, attrs1, &mut MemoSubtyping::default())
    }

    fn permissive_least_upper_bound_memo<'a>(
        attrs0: &'a Attributes,
        attrs1: &'a Attributes,
        memo: &mut MemoSubtyping<'a>,
    ) -> Attributes {
        Attributes::with_attributes(
            Self::attributes_lub_iter(attrs0, attrs1, ValidationMode::Permissive, memo)
                .flat_map(|r| r.map(|(k, v)| (k.clone(), v))),
        )
    }
}

impl PartialEq for Attributes {
    fn eq(&self, other: &Self) -> bool {
        MemoComparator::default().attrs_eq(self, other)
    }
}

impl Eq for Attributes {}

impl PartialOrd for Attributes {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Attributes {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        MemoComparator::default().attrs_cmp(self, other)
    }
}

// Ignores the attribute types, so hashing is O(width) and not the size of the
// expansion. This is consistent with `Eq`.
impl std::hash::Hash for Attributes {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.attrs.len().hash(state);
        for (name, attr) in self.attrs.iter() {
            name.hash(state);
            attr.is_required.hash(state);
        }
    }
}

/// Used to tag record types to indicate if their attributes record is open or
/// closed.
#[derive(Hash, Ord, PartialOrd, Eq, PartialEq, Debug, Copy, Clone, Default)]
pub enum OpenTag {
    /// The attributes are open. A value of this type may have attributes other
    /// than those listed.
    OpenAttributes,
    /// The attributes are closed. The attributes for a value of this type must
    /// exactly match the attributes listed in the type.
    #[default]
    ClosedAttributes,
}

impl OpenTag {
    pub(crate) fn is_open(self) -> bool {
        match self {
            OpenTag::OpenAttributes => true,
            OpenTag::ClosedAttributes => false,
        }
    }
}

/// Represents a type which is some specific entity type, one of a set of
/// possible entity types or _any_ entity type. In strict typing, only the
/// single-entity-type case is constructed.
///
/// The subtyping lattice for these types is that `Entity` <: `AnyEntity`.
#[derive(Hash, Ord, PartialOrd, Eq, PartialEq, Debug, Clone)]
pub enum EntityKind {
    /// Any entity type
    AnyEntity,
    /// An entity reference type. An entity reference might be a reference to one
    /// of multiple possible entity types when the entity references is the
    /// result of a least upper bound. An arbitrary entity without a name is
    /// represented using the `AnyEntity` entity kind.
    ///
    /// Attributes in this case are not stored inline but must be looked up in
    /// the schema, based on the elements of the [`EntityLUB`].
    Entity(EntityLUB),
}

impl EntityKind {
    pub(crate) fn as_entity_lub(&self) -> Option<&EntityLUB> {
        match self {
            EntityKind::AnyEntity => None,
            EntityKind::Entity(lub) => Some(lub),
        }
    }

    /// Return `true` if this entity may have additional undeclared attributes.
    pub(crate) fn has_open_attributes_record(&self, schema: &ValidatorSchema) -> bool {
        match self {
            // The `AnyEntity` type has no declared attributes, but it is a
            // super type of all other entity types which may have attributes,
            // so it clearly may have additional attributes.
            EntityKind::AnyEntity => true,
            // An entity LUB may have additional attributes if any of the
            // elements may have additional attributes.
            EntityKind::Entity(lub) => lub.iter().any(|e_name| {
                // Actions may never have any attributes, making their attributes record closed.
                !e_name.is_action()
                    && schema
                        .get_entity_type(e_name)
                        .map(|e_type| e_type.open_attributes())
                        // The entity type was not found in the schema, so we know
                        // nothing about it and must assume that it may have
                        // additional attributes.
                        .unwrap_or(OpenTag::OpenAttributes)
                        .is_open()
            }),
        }
    }

    /// Get the type of the given attribute in this entity.
    ///
    /// - If the attribute is known to not exist on this entity, returns `None`.
    /// - If the attribute is known to be optional on this entity, returns `Some` with the type.
    ///   (Note that [`AttributeType`] contains an `is_required` flag, so you can distinguish this case.)
    /// - If the attribute may exist, but multiple types are possible for the
    ///   attribute (e.g., `AnyEntity`), returns `None`.
    pub(crate) fn get_attr(&self, schema: &ValidatorSchema, attr: &str) -> Option<AttributeType> {
        match self {
            EntityKind::Entity(lub) => lub.get_attribute_types(schema).get_attr(attr).cloned(),
            EntityKind::AnyEntity => {
                // the attribute may exist, but multiple types for it are possible
                None
            }
        }
    }

    /// Get all the attributes _known to exist_ for this entity.
    ///
    /// For `AnyEntity`, this will be empty, as there are no
    /// attribute names we _know_ must exist (even though `AnyEntity` types may
    /// clearly have attributes).
    /// For LUB types, this will return only the attribute names known to exist
    /// in the LUB.
    pub fn all_known_attrs(&self, schema: &ValidatorSchema) -> Attributes {
        // Wish the clone here could be avoided, but `get_attribute_types` returns an owned `Attributes`.
        match self {
            EntityKind::AnyEntity => Attributes::with_attributes(None),
            EntityKind::Entity(lub) => lub.get_attribute_types(schema),
        }
    }

    pub(crate) fn least_upper_bound(
        e0: &EntityKind,
        e1: &EntityKind,
        mode: ValidationMode,
    ) -> Result<EntityKind, LubHelp> {
        use EntityKind::*;
        match (e0, e1) {
            (Entity(lub0), Entity(lub1)) => {
                if mode.is_strict() && lub0 != lub1 {
                    Err(LubHelp::EntityType)
                } else {
                    Ok(Entity(lub0.least_upper_bound(lub1)))
                }
            }

            (AnyEntity, AnyEntity) => Ok(AnyEntity),

            (AnyEntity, Entity(_)) | (Entity(_), AnyEntity) => {
                if mode.is_strict() {
                    Err(LubHelp::EntityType)
                } else {
                    Ok(AnyEntity)
                }
            }
        }
    }

    /// Entity subtype is based on the lattice `named entity <: arbitrary entity`.
    pub(crate) fn is_subtype(e0: &EntityKind, e1: &EntityKind, mode: ValidationMode) -> bool {
        use EntityKind::*;
        match (e0, e1) {
            (Entity(lub0), Entity(lub1)) => {
                if mode.is_strict() {
                    lub0 == lub1
                } else {
                    lub0.is_subtype(lub1)
                }
            }

            (AnyEntity, AnyEntity) => true,
            (Entity(_), AnyEntity) => !mode.is_strict(),
            (AnyEntity, Entity(_)) => false,
        }
    }
}

/// Contains the type of a record attribute and if the attribute is required.
#[derive(Ord, PartialOrd, Educe, Debug, Clone)]
#[educe(Eq, PartialEq, Hash)]
pub struct AttributeType {
    /// The type of the attribute.
    pub attr_type: Arc<Type>,

    /// True when the attribute must be present. False if it is optional, and so
    /// may not be present in a record or entity.
    pub is_required: bool,
    ///  Source location - if available
    #[cfg(feature = "extended-schema")]
    #[educe(PartialEq(ignore))]
    pub loc: Option<Loc>,
}

impl AttributeType {
    /// Construct an [`AttributeType`] with some type that may be required or
    /// optional as specified by the `is_required` parameter.
    pub fn new(attr_type: Arc<Type>, is_required: bool) -> Self {
        Self {
            attr_type,
            is_required,
            #[cfg(feature = "extended-schema")]
            loc: None,
        }
    }

    #[cfg(feature = "extended-schema")]
    /// Construct an [`AttributeType`] with some type that may be required or
    /// optional as specified by the `is_required` parameter - includes source location
    pub fn new_with_loc(attr_type: Arc<Type>, is_required: bool, loc: Option<Loc>) -> Self {
        Self {
            attr_type,
            is_required,
            loc,
        }
    }

    /// Construct an [`AttributeType`] for an attribute that is required.
    pub fn required_attribute(attr_type: Arc<Type>) -> Self {
        Self::new(attr_type, true)
    }

    /// Construct an [`AttributeType`] for an attribute that is optional.
    pub fn optional_attribute(attr_type: Arc<Type>) -> Self {
        Self::new(attr_type, false)
    }

    /// Is the attribute required?
    pub fn is_required(&self) -> bool {
        self.is_required
    }

    /// Display just the type portion of the [`AttributeType`], ignoring the
    /// `is_required` flag
    fn display_type(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.attr_type.fmt(f)
    }

    /// Get the least upper bound of two [`AttributeType`]s
    fn least_upper_bound<'a>(
        ty0: &'a AttributeType,
        ty1: &'a AttributeType,
        mode: ValidationMode,
        memo: &mut MemoSubtyping<'a>,
    ) -> Result<AttributeType, LubHelp> {
        Type::least_upper_bound_memo(&ty0.attr_type, &ty1.attr_type, mode, memo).and_then(|lub| {
            let is_lub_required = ty0.is_required() && ty1.is_required();
            if mode.is_strict() && ty0.is_required() != ty1.is_required() {
                Err(LubHelp::AttributeQualifier)
            } else {
                Ok(AttributeType::new(lub.into(), is_lub_required))
            }
        })
    }

    /// Is `ty0` a subtype of `ty1`?
    fn is_subtype<'a>(
        ty0: &'a AttributeType,
        ty1: &'a AttributeType,
        mode: ValidationMode,
        memo: &mut MemoSubtyping<'a>,
    ) -> bool {
        let qualifier_subtype = if mode.is_strict() {
            ty0.is_required() == ty1.is_required()
        } else {
            ty0.is_required() || !ty1.is_required()
        };
        qualifier_subtype && Type::is_subtype_memo(&ty0.attr_type, &ty1.attr_type, mode, memo)
    }
}

/// The address of a record's attribute map. It borrows the map, so the address
/// can't be reused while the `RecordId` exists, which makes it a sound memo key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordId<'a>(ByRef<'a, BTreeMap<SmolStr, AttributeType>>);

type CoreRecordId<'a> = ByRef<'a, BTreeMap<SmolStr, CoreAttributeType>>;

impl std::fmt::Debug for RecordId<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecordId({:p})", self.0 .0)
    }
}

/// The record types reachable from two or more places in a schema, compared by
/// address.
/// Structurally equal records in different `Arc`s are not shared.
/// Entity attribute maps and action context are roots, so the entity/context
/// "record" type is not counted, only records nested in them.
#[derive(Debug, Default)]
pub struct SharedRecords<'a> {
    in_degree: HashMap<RecordId<'a>, usize>,
}

impl<'a> SharedRecords<'a> {
    /// Count the references to each record type in `schema`.
    pub fn of_schema(schema: &'a ValidatorSchema) -> Self {
        let mut vis = HashSet::<RecordId<'a>>::new();
        let mut shared = Self::default();
        for ety in schema.entity_types() {
            shared.add_children(&mut vis, ety.attributes());
            if let Some(tags) = ety.tag_type() {
                shared.add_type(&mut vis, tags);
            }
        }
        for action in schema.action_ids() {
            if let Some(Type::Record { attrs, .. }) = action.context() {
                shared.add_children(&mut vis, attrs);
            }
        }
        shared
    }

    /// Whether `attrs` is referenced from two or more places.
    pub fn is_shared(&self, attrs: &'a Attributes) -> bool {
        self.in_degree.get(&attrs.id()).is_some_and(|x| *x >= 2)
    }

    fn add_children(&mut self, vis: &mut HashSet<RecordId<'a>>, attrs: &'a Attributes) {
        for (_, attr) in attrs.iter() {
            self.add_type(vis, &attr.attr_type);
        }
    }

    fn add_record(&mut self, vis: &mut HashSet<RecordId<'a>>, attrs: &'a Attributes) {
        *self.in_degree.entry(attrs.id()).or_default() += 1;
        if vis.insert(attrs.id()) {
            self.add_children(vis, attrs);
        }
    }

    fn add_type(&mut self, vis: &mut HashSet<RecordId<'a>>, ty: &'a Type) {
        // Records are the only nodes with more than one child, so they are the
        // only nodes that need to be memoized.
        match ty {
            Type::Record { attrs, .. } => self.add_record(vis, attrs),
            Type::Set {
                element_type: Some(element_type),
            } => self.add_type(vis, element_type),
            _ => {}
        }
    }
}

/// Tables for subtyping and least upper bounds.
///
/// Each pair of records is visited once for a given table, and the lub or subtype information
/// is recorded. The keys don't include the mode, so a table is only valid for one mode.
#[derive(Default)]
struct MemoSubtyping<'a> {
    subtype: HashMap<(RecordId<'a>, RecordId<'a>), bool>,
    lub: HashMap<(RecordId<'a>, RecordId<'a>), Result<Attributes, LubHelp>>,
}

/// Tables for equality and ordering.
#[derive(Default)]
struct MemoComparator<'a> {
    eq: HashMap<(RecordId<'a>, RecordId<'a>), bool>,
    cmp: HashMap<(RecordId<'a>, RecordId<'a>), std::cmp::Ordering>,
}

impl<'a> MemoComparator<'a> {
    fn type_eq(&mut self, ty0: &'a Type, ty1: &'a Type) -> bool {
        match (ty0, ty1) {
            (Type::Never, Type::Never)
            | (Type::Long, Type::Long)
            | (Type::String, Type::String) => true,
            (Type::Bool(b0), Type::Bool(b1)) => b0 == b1,
            (Type::Entity(k0), Type::Entity(k1)) => k0 == k1,
            (Type::Set { element_type: e0 }, Type::Set { element_type: e1 }) => match (e0, e1) {
                (Some(e0), Some(e1)) => Arc::ptr_eq(e0, e1) || self.type_eq(e0, e1),
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            },
            (
                Type::Record {
                    attrs: attrs0,
                    open_attributes: open0,
                },
                Type::Record {
                    attrs: attrs1,
                    open_attributes: open1,
                },
            ) => open0 == open1 && self.attrs_eq(attrs0, attrs1),
            (Type::ExtensionType { name: n0 }, Type::ExtensionType { name: n1 }) => n0 == n1,
            (
                Type::Never
                | Type::Long
                | Type::String
                | Type::Bool(..)
                | Type::Entity(..)
                | Type::Set { .. }
                | Type::Record { .. }
                | Type::ExtensionType { .. },
                _,
            ) => false,
        }
    }

    fn attrs_eq(&mut self, attrs0: &'a Attributes, attrs1: &'a Attributes) -> bool {
        if Arc::ptr_eq(&attrs0.attrs, &attrs1.attrs) {
            return true;
        }
        let key = (attrs0.id(), attrs1.id());
        if let Some(result) = self.eq.get(&key) {
            return *result;
        }
        let result = attrs0.attrs.len() == attrs1.attrs.len()
            && attrs0
                .attrs
                .iter()
                .zip(attrs1.attrs.iter())
                .all(|((k0, ty0), (k1, ty1))| {
                    // `AttributeType` equality ignores the source location.
                    k0 == k1
                        && ty0.is_required == ty1.is_required
                        && (Arc::ptr_eq(&ty0.attr_type, &ty1.attr_type)
                            || self.type_eq(&ty0.attr_type, &ty1.attr_type))
                });
        self.eq.insert(key, result);
        result
    }

    fn type_cmp(&mut self, ty0: &'a Type, ty1: &'a Type) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (ty0, ty1) {
            (Type::Bool(b0), Type::Bool(b1)) => b0.cmp(b1),
            (Type::Entity(k0), Type::Entity(k1)) => k0.cmp(k1),
            (Type::Set { element_type: e0 }, Type::Set { element_type: e1 }) => match (e0, e1) {
                (Some(e0), Some(e1)) => {
                    if Arc::ptr_eq(e0, e1) {
                        Ordering::Equal
                    } else {
                        self.type_cmp(e0, e1)
                    }
                }
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
            },
            (
                Type::Record {
                    attrs: attrs0,
                    open_attributes: open0,
                },
                Type::Record {
                    attrs: attrs1,
                    open_attributes: open1,
                },
            ) => self
                .attrs_cmp(attrs0, attrs1)
                .then_with(|| open0.cmp(open1)),
            (Type::ExtensionType { name: n0 }, Type::ExtensionType { name: n1 }) => n0.cmp(n1),
            // Different constructors, or the same constructor without fields.
            _ => ty0.cmp(ty1),
        }
    }

    /// Lexicographic order on the `(name, attribute type)` entries, as for a
    /// `BTreeMap`.
    fn attrs_cmp(&mut self, attrs0: &'a Attributes, attrs1: &'a Attributes) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        if Arc::ptr_eq(&attrs0.attrs, &attrs1.attrs) {
            return Ordering::Equal;
        }
        let key = (attrs0.id(), attrs1.id());
        if let Some(result) = self.cmp.get(&key) {
            return *result;
        }
        let mut result = Ordering::Equal;
        let mut entries0 = attrs0.attrs.iter();
        let mut entries1 = attrs1.attrs.iter();
        loop {
            match (entries0.next(), entries1.next()) {
                (None, None) => break,
                (None, Some(_)) => {
                    result = Ordering::Less;
                    break;
                }
                (Some(_), None) => {
                    result = Ordering::Greater;
                    break;
                }
                (Some((k0, ty0)), Some((k1, ty1))) => {
                    // The order of the fields of `AttributeType`, as in its
                    // derived `Ord`.
                    let entry = k0
                        .cmp(k1)
                        .then_with(|| {
                            if Arc::ptr_eq(&ty0.attr_type, &ty1.attr_type) {
                                Ordering::Equal
                            } else {
                                self.type_cmp(&ty0.attr_type, &ty1.attr_type)
                            }
                        })
                        .then_with(|| ty0.is_required.cmp(&ty1.is_required));
                    #[cfg(feature = "extended-schema")]
                    let entry = entry.then_with(|| ty0.loc.cmp(&ty1.loc));
                    if entry != Ordering::Equal {
                        result = entry;
                        break;
                    }
                }
            }
        }
        self.cmp.insert(key, result);
        result
    }
}

/// Stack-based iterator that traverses [`Type`]s, yielding only leaf types
/// (i.e., everything except `Set` and `Record`, which are recursed into).
///
/// Note: the inclusion of duplicate types in this iterator is not entirely
/// predictable. The iterator does not generally remove duplicates, but it does
/// use pointer equality to avoid visiting shared records multiple times. This
/// applies to types parsed from a schema where they reference the same common
/// type, but it could also apply any time two `Type`s happen to alias due to a
/// clone elsewhere in the code.
pub(crate) struct TypeIterator<'a> {
    stack: Vec<&'a Type>,
    /// The attribute maps of the record types already traversed, compared with
    /// pointer equality.
    seen_records: HashSet<ByRef<'a, BTreeMap<SmolStr, AttributeType>>>,
}

/// A reference compared and hashed by address rather than by value. Holding
/// the reference keeps the referent alive, so its address can't be reused by
/// another value while this exists.
struct ByRef<'a, T>(&'a T);

// Not derived: the derive would require `T: Clone`.
impl<T> Clone for ByRef<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for ByRef<'_, T> {}

impl<'a, T> Eq for ByRef<'a, T> {}

impl<'a, T> PartialEq for ByRef<'a, T> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.0, other.0)
    }
}

impl<'a, T> std::hash::Hash for ByRef<'a, T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::ptr::hash(self.0, state);
    }
}

impl<'a> TypeIterator<'a> {
    pub(crate) fn new(roots: Vec<&'a Type>) -> Self {
        Self {
            stack: roots,
            seen_records: HashSet::new(),
        }
    }
}

impl<'a> Iterator for TypeIterator<'a> {
    type Item = &'a Type;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let ty = self.stack.pop()?;
            match ty {
                Type::Set {
                    element_type: Some(el),
                } => self.stack.push(el),
                Type::Record { attrs, .. } => {
                    if self.seen_records.insert(ByRef(Arc::as_ref(&attrs.attrs))) {
                        for (_, attr) in attrs.iter() {
                            self.stack.push(&attr.attr_type);
                        }
                    }
                }
                _ => return Some(ty),
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::panic, clippy::indexing_slicing, reason = "unit tests")]
mod test {
    use super::*;
    use crate::validator::json_schema;
    use cool_asserts::assert_matches;

    impl Type {
        pub(crate) fn entity_lub<'a>(es: impl IntoIterator<Item = &'a str>) -> Type {
            let lub = EntityLUB {
                lub_elements: NonEmpty::collect(
                    es.into_iter().sorted().map(|e| e.parse().unwrap()),
                )
                .unwrap(),
            };
            assert!(!lub.lub_elements.is_empty());
            Type::Entity(EntityKind::Entity(lub))
        }

        pub(crate) fn open_record_with_required_attributes(
            required_attrs: impl IntoIterator<Item = (SmolStr, Arc<Type>)>,
        ) -> Type {
            Type::Record {
                attrs: Attributes::with_required_attributes(required_attrs),
                open_attributes: OpenTag::OpenAttributes,
            }
        }

        pub(crate) fn closed_record_with_required_attributes(
            required_attrs: impl IntoIterator<Item = (SmolStr, Arc<Type>)>,
        ) -> Type {
            Type::record_with_required_attributes(required_attrs, OpenTag::ClosedAttributes)
        }

        pub(crate) fn open_record_with_attributes(
            attrs: impl IntoIterator<Item = (SmolStr, AttributeType)>,
        ) -> Type {
            Self::record_with_attributes(attrs, OpenTag::OpenAttributes)
        }

        pub(crate) fn closed_record_with_attributes(
            attrs: impl IntoIterator<Item = (SmolStr, AttributeType)>,
        ) -> Type {
            Self::record_with_attributes(attrs, OpenTag::ClosedAttributes)
        }
    }

    #[track_caller] // report the caller's location as the location of the panic, not the location in this function
    fn assert_least_upper_bound(
        mode: ValidationMode,
        lhs: Type,
        rhs: Type,
        lub: Result<Type, LubHelp>,
    ) {
        assert_eq!(
            Type::least_upper_bound(&lhs, &rhs, mode),
            lub,
            "assert_least_upper_bound({lhs:?}, {rhs:?}, {lub:?}, {mode:?})",
        );

        if let Ok(lub_ty) = &lub {
            // Also assert that types are subtypes of the LUB
            assert!(
                Type::is_subtype(&lhs, lub_ty, mode),
                "{lhs:?} </: ({mode:?}) {lub_ty:?}"
            );
            assert!(
                Type::is_subtype(&rhs, lub_ty, mode),
                "{rhs:?} </: ({mode:?}) {lub_ty:?}"
            );

            // Permissive LUB should be the same as strict when the strict LUB is defined.
            if mode == ValidationMode::Strict {
                assert_least_upper_bound(ValidationMode::Permissive, lhs, rhs, lub);
            }
        } else if mode == ValidationMode::Permissive {
            // Lub is `Err` for permissive, so it should also be `Err` for strict.
            assert_least_upper_bound(ValidationMode::Strict, lhs, rhs, lub);
        }
    }
    #[track_caller] // report the caller's location as the location of the panic, not the location in this function
    fn assert_entity_lub(
        schema: ValidatorSchema,
        mode: ValidationMode,
        lhs: Type,
        rhs: Type,
        lub_names: &[&str],
        lub_attrs: &[(&str, Type)],
    ) {
        let lub = Type::least_upper_bound(&lhs, &rhs, mode);
        assert_matches!(&lub, Ok(Type::Entity(EntityKind::Entity(entity_lub))) => {
            assert_eq!(
                NonEmpty::collect(
                    lub_names
                        .iter()
                        .sorted()
                        .map(|s| s.parse().expect("Expected valid entity type name."))
                ).unwrap(),
                entity_lub.lub_elements,
                "Incorrect entity types composing LUB for {mode:?}."
            );
            assert_eq!(
                Attributes::with_attributes(
                    lub_attrs
                        .iter()
                        .map(|(s, t)| (
                            AsRef::<str>::as_ref(s).into(),
                            AttributeType::required_attribute(t.clone().into())
                        ))
                ),
                entity_lub.get_attribute_types(&schema),
                "Incorrect computed record type for LUB for {mode:?}."
            );
        });

        // Also assert that types are subtypes of the LUB
        assert!(
            Type::is_subtype(&lhs, lub.as_ref().unwrap(), mode),
            "{lhs:?} </: ({mode:?}) {lub:?}"
        );
        assert!(
            Type::is_subtype(&rhs, lub.as_ref().unwrap(), mode),
            "{rhs:?} </: ({mode:?}) {lub:?}"
        );

        // Permissive LUB should be the same as strict when the strict LUB is defined.
        if mode == ValidationMode::Strict {
            assert_entity_lub(
                schema,
                ValidationMode::Permissive,
                lhs,
                rhs,
                lub_names,
                lub_attrs,
            );
        }
    }

    #[test]
    fn test_primitive_lub() {
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::Bool(BoolType::False),
            Type::Bool(BoolType::True),
            Ok(Type::primitive_boolean()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::Bool(BoolType::False),
            Type::Bool(BoolType::False),
            Ok(Type::Bool(BoolType::False)),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::Bool(BoolType::False),
            Type::primitive_boolean(),
            Ok(Type::primitive_boolean()),
        );

        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::Bool(BoolType::True),
            Type::Bool(BoolType::True),
            Ok(Type::Bool(BoolType::True)),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::Bool(BoolType::True),
            Type::Bool(BoolType::False),
            Ok(Type::primitive_boolean()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::Bool(BoolType::True),
            Type::primitive_boolean(),
            Ok(Type::primitive_boolean()),
        );

        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::primitive_boolean(),
            Type::Bool(BoolType::False),
            Ok(Type::primitive_boolean()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::primitive_boolean(),
            Type::Bool(BoolType::True),
            Ok(Type::primitive_boolean()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::primitive_boolean(),
            Type::primitive_boolean(),
            Ok(Type::primitive_boolean()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::primitive_string(),
            Type::primitive_string(),
            Ok(Type::primitive_string()),
        );

        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::primitive_long(),
            Type::primitive_long(),
            Ok(Type::primitive_long()),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::Bool(BoolType::False),
            Type::primitive_string(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::Bool(BoolType::False),
            Type::primitive_long(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::Bool(BoolType::True),
            Type::primitive_string(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::Bool(BoolType::True),
            Type::primitive_long(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::primitive_boolean(),
            Type::primitive_string(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::primitive_boolean(),
            Type::primitive_long(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::primitive_string(),
            Type::primitive_long(),
            Err(LubHelp::None),
        );
    }

    #[test]
    fn test_extension_lub() {
        let ipaddr: Name = "ipaddr".parse().expect("should be a valid identifier");
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::extension(ipaddr.clone()),
            Type::extension(ipaddr.clone()),
            Ok(Type::extension(ipaddr.clone())),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::extension(ipaddr.clone()),
            Type::extension("test".parse().expect("should be a valid identifier")),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::extension(ipaddr.clone()),
            Type::Bool(BoolType::False),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::extension(ipaddr.clone()),
            Type::primitive_string(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::extension(ipaddr),
            Type::any_entity_reference(),
            Err(LubHelp::None),
        );
    }

    #[test]
    fn test_set_lub() {
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::set(Type::Bool(BoolType::True).into()),
            Type::set(Type::Bool(BoolType::True).into()),
            Ok(Type::set(Type::Bool(BoolType::True).into())),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::set(Type::Bool(BoolType::False).into()),
            Type::set(Type::Bool(BoolType::True).into()),
            Ok(Type::set(Type::primitive_boolean().into())),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::set(Type::primitive_boolean().into()),
            Type::set(Type::primitive_long().into()),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::set(Type::primitive_boolean().into()),
            Type::primitive_boolean(),
            Err(LubHelp::None),
        );

        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::any_set(),
            Type::any_set(),
            Ok(Type::any_set()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::any_set(),
            Type::set(Type::primitive_long().into()),
            Ok(Type::any_set()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::set(Type::primitive_long().into()),
            Type::any_set(),
            Ok(Type::any_set()),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::any_set(),
            Type::primitive_boolean(),
            Err(LubHelp::None),
        );
    }

    #[test]
    fn test_record_undef_lub() {
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::open_record_with_attributes(None),
            Type::primitive_string(),
            Err(LubHelp::None),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_attributes(None),
            Type::primitive_string(),
            Err(LubHelp::None),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_attributes(None),
            Type::set(Type::primitive_boolean().into()),
            Err(LubHelp::None),
        );
    }

    #[test]
    fn test_record_lub() {
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_attributes(None),
            Type::closed_record_with_attributes(None),
            Ok(Type::closed_record_with_attributes(None)),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_attributes(None),
            Type::open_record_with_attributes(None),
            Ok(Type::open_record_with_attributes(None)),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::open_record_with_attributes(None),
            Type::closed_record_with_attributes(None),
            Ok(Type::open_record_with_attributes(None)),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::open_record_with_attributes(None),
            Type::open_record_with_attributes(None),
            Ok(Type::open_record_with_attributes(None)),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::Bool(BoolType::False).into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::primitive_string().into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Ok(Type::open_record_with_required_attributes([(
                "bar".into(),
                Type::primitive_long().into(),
            )])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::Bool(BoolType::False).into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::primitive_string().into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Err(LubHelp::None),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_required_attributes([(
                "bar".into(),
                Type::primitive_long().into(),
            )]),
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::primitive_string().into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Ok(Type::open_record_with_required_attributes([(
                "bar".into(),
                Type::primitive_long().into(),
            )])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_required_attributes([(
                "bar".into(),
                Type::primitive_long().into(),
            )]),
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::primitive_string().into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Err(LubHelp::RecordWidth),
        );

        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_required_attributes([(
                "a".into(),
                Type::Bool(BoolType::True).into(),
            )]),
            Type::closed_record_with_required_attributes([(
                "a".into(),
                Type::Bool(BoolType::False).into(),
            )]),
            Ok(Type::closed_record_with_required_attributes([(
                "a".into(),
                Type::primitive_boolean().into(),
            )])),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::Bool(BoolType::False).into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::Bool(BoolType::True).into()),
                ("baz".into(), Type::primitive_long().into()),
            ]),
            Ok(Type::open_record_with_required_attributes([(
                "foo".into(),
                Type::primitive_boolean().into(),
            )])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::Bool(BoolType::False).into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::Bool(BoolType::True).into()),
                ("baz".into(), Type::primitive_long().into()),
            ]),
            Err(LubHelp::RecordWidth),
        );

        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_required_attributes([(
                "foo".into(),
                Type::Bool(BoolType::False).into(),
            )]),
            Type::closed_record_with_required_attributes([(
                "foo".into(),
                Type::Bool(BoolType::True).into(),
            )]),
            Ok(Type::closed_record_with_required_attributes([(
                "foo".into(),
                Type::primitive_boolean().into(),
            )])),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
                (
                    "bar".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), true),
                ),
                (
                    "bar".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Ok(Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
                (
                    "bar".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
                (
                    "bar".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), true),
                ),
                (
                    "bar".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Err(LubHelp::AttributeQualifier),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
                (
                    "bar".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), true),
                ),
                (
                    "baz".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Ok(Type::open_record_with_attributes([(
                "foo".into(),
                AttributeType::new(Type::primitive_long().into(), false),
            )])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
                (
                    "bar".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Type::closed_record_with_attributes([
                (
                    "foo".into(),
                    AttributeType::new(Type::primitive_long().into(), true),
                ),
                (
                    "baz".into(),
                    AttributeType::new(Type::primitive_long().into(), false),
                ),
            ]),
            Err(LubHelp::RecordWidth),
        );

        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::open_record_with_attributes([(
                "foo".into(),
                AttributeType::new(Type::Bool(BoolType::False).into(), true),
            )]),
            Type::closed_record_with_attributes([(
                "foo".into(),
                AttributeType::new(Type::Bool(BoolType::True).into(), true),
            )]),
            Ok(Type::open_record_with_attributes([(
                "foo".into(),
                AttributeType::new(Type::primitive_boolean().into(), true),
            )])),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_required_attributes([(
                "a".into(),
                Type::primitive_long().into(),
            )]),
            Type::closed_record_with_attributes([]),
            Ok(Type::open_record_with_attributes([])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::closed_record_with_required_attributes([(
                "a".into(),
                Type::primitive_long().into(),
            )]),
            Type::closed_record_with_attributes([]),
            Err(LubHelp::RecordWidth),
        );
    }

    fn simple_schema() -> ValidatorSchema {
        ValidatorSchema::from_schema_frag(
            json_schema::Fragment::from_json_value(serde_json::json!({ "":
            {
                "entityTypes": {
                    "foo": {},
                    "bar": {}
                },
                "actions": {}
            }}))
            .expect("Expected valid schema"),
            Extensions::all_available(),
        )
        .expect("Expected valid schema")
    }

    #[test]
    fn test_entity_lub() {
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::any_entity_reference(),
            Type::any_entity_reference(),
            Ok(Type::any_entity_reference()),
        );
        assert_entity_lub(
            simple_schema(),
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("foo"),
            Type::named_entity_reference_from_str("bar"),
            &["foo", "bar"],
            &[],
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::named_entity_reference_from_str("foo"),
            Type::named_entity_reference_from_str("bar"),
            Err(LubHelp::EntityType),
        );
        assert_entity_lub(
            simple_schema(),
            ValidationMode::Strict,
            Type::named_entity_reference_from_str("foo"),
            Type::named_entity_reference_from_str("foo"),
            &["foo"],
            &[],
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::any_entity_reference(),
            Type::named_entity_reference_from_str("foo"),
            Ok(Type::any_entity_reference()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::any_entity_reference(),
            Type::named_entity_reference_from_str("foo"),
            Err(LubHelp::EntityType),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("foo"),
            Type::primitive_boolean(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("foo"),
            Type::set(Type::any_entity_reference().into()),
            Err(LubHelp::None),
        );
    }

    fn action_schema() -> ValidatorSchema {
        ValidatorSchema::from_schema_frag(
            json_schema::Fragment::from_json_value(serde_json::json!({
            "": {
                "entityTypes": { "foo": {}},
                "actions": {
                    "view": { "appliesTo": {"principalTypes": [], "resourceTypes": []} },
                    "edit": { "appliesTo": {"principalTypes": [], "resourceTypes": []} },
                }
            },
            "ns": {
                "entityTypes": {},
                "actions": {
                    "move": { "appliesTo": {"principalTypes": [], "resourceTypes": []} },
                }
            }}))
            .expect("Expected valid schema"),
            Extensions::all_available(),
        )
        .expect("Expected valid schema")
    }

    /// Test cases with entity type Action are interesting because Action
    /// does not need to be declared in the entity type list.
    #[test]
    fn test_action_entity_lub() {
        let action_view_ty =
            Type::euid_literal(&r#"Action::"view""#.parse().unwrap(), &action_schema()).unwrap();

        assert_least_upper_bound(
            ValidationMode::Strict,
            action_view_ty.clone(),
            action_view_ty.clone(),
            Ok(action_view_ty.clone()),
        );

        // This test case seems a little odd, but the types actually only track
        // the entity type, not the id, so the `Action::"edit"` type is
        // identical to `Action::"view"`.
        assert_least_upper_bound(
            ValidationMode::Strict,
            action_view_ty.clone(),
            Type::euid_literal(&r#"Action::"edit""#.parse().unwrap(), &action_schema()).unwrap(),
            Ok(action_view_ty.clone()),
        );

        // These actions have different entity types, so we give `AnyEntity` as
        // the permissive LUB, and error in strict mode.
        assert_least_upper_bound(
            ValidationMode::Permissive,
            action_view_ty.clone(),
            Type::euid_literal(&r#"ns::Action::"move""#.parse().unwrap(), &action_schema())
                .unwrap(),
            Ok(Type::entity_lub(["ns::Action", "Action"])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            action_view_ty.clone(),
            Type::euid_literal(&r#"ns::Action::"move""#.parse().unwrap(), &action_schema())
                .unwrap(),
            Err(LubHelp::EntityType),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            action_view_ty.clone(),
            Type::named_entity_reference_from_str("foo"),
            Ok(Type::entity_lub(["Action", "foo"])),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            action_view_ty.clone(),
            Type::named_entity_reference_from_str("foo"),
            Err(LubHelp::EntityType),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            action_view_ty.clone(),
            Type::any_entity_reference(),
            Ok(Type::any_entity_reference()),
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            action_view_ty.clone(),
            Type::any_entity_reference(),
            Err(LubHelp::EntityType),
        );

        assert_least_upper_bound(
            ValidationMode::Permissive,
            action_view_ty.clone(),
            Type::primitive_long(),
            Err(LubHelp::None),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            action_view_ty,
            Type::any_record(),
            Err(LubHelp::EntityRecord),
        );
    }

    fn attr_schema() -> ValidatorSchema {
        ValidatorSchema::from_schema_frag(
            json_schema::Fragment::from_json_value(serde_json::json!(
            {"": {
                "entityTypes": {
                    "foo": {},
                    "bar": {},
                    "baz": {
                        "shape": {
                            "type": "Record",
                            "attributes": {
                                "a": {"type": "Long"},
                                "b": {"type": "String"},
                                "c": {"type": "Entity", "name": "foo"}
                            }
                        }
                    },
                    "buz": {
                        "shape": {
                            "type": "Record",
                            "attributes": {
                                "a": {"type": "Long"},
                                "b": {"type": "Long"},
                                "c": {"type": "Entity", "name": "bar"}
                            }
                        }
                    }
                },
                "actions": {}
            }}))
            .expect("Expected valid schema"),
            Extensions::all_available(),
        )
        .expect("Expected valid schema")
    }

    #[test]
    fn test_entity_lub_with_attributes() {
        assert_entity_lub(
            attr_schema(),
            ValidationMode::Strict,
            Type::named_entity_reference_from_str("baz"),
            Type::named_entity_reference_from_str("baz"),
            &["baz"],
            &[
                ("a", Type::primitive_long()),
                ("b", Type::primitive_string()),
                ("c", Type::named_entity_reference_from_str("foo")),
            ],
        );
        assert_entity_lub(
            attr_schema(),
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("baz"),
            Type::named_entity_reference_from_str("foo"),
            &["baz", "foo"],
            &[],
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::named_entity_reference_from_str("baz"),
            Type::named_entity_reference_from_str("foo"),
            Err(LubHelp::EntityType),
        );
        assert_entity_lub(
            attr_schema(),
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("baz"),
            Type::named_entity_reference_from_str("buz"),
            &["baz", "buz"],
            &[
                ("a", Type::primitive_long()),
                ("c", Type::entity_lub(["foo", "bar"])),
            ],
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::named_entity_reference_from_str("baz"),
            Type::named_entity_reference_from_str("buz"),
            Err(LubHelp::EntityType),
        );
    }

    #[test]
    fn test_record_entity_lub() {
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::any_entity_reference(),
            Type::any_record(),
            Err(LubHelp::EntityRecord),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_attributes(None),
            Type::any_entity_reference(),
            Err(LubHelp::EntityRecord),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::closed_record_with_required_attributes([
                ("foo".into(), Type::Bool(BoolType::False).into()),
                ("bar".into(), Type::primitive_long().into()),
            ]),
            Type::any_entity_reference(),
            Err(LubHelp::EntityRecord),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("foo"),
            Type::any_record(),
            Err(LubHelp::EntityRecord),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("baz"),
            Type::any_record(),
            Err(LubHelp::EntityRecord),
        );
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("buz"),
            Type::closed_record_with_required_attributes(vec![
                ("a".into(), Type::primitive_long().into()),
                ("b".into(), Type::primitive_long().into()),
                (
                    "c".into(),
                    Type::named_entity_reference_from_str("bar").into(),
                ),
            ]),
            Err(LubHelp::EntityRecord),
        );
    }

    // Direct test of LUB computation which causes a non-termination bug.
    // Triggering bug required a schema like this:
    // entity U = {
    //   foo: {
    //     foo: U
    //   }
    // };
    //
    // The current implementation no longer uses the schema when computing the LUB.
    #[test]
    fn record_entity_lub_non_term() {
        assert_least_upper_bound(
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("U"),
            Type::closed_record_with_required_attributes([(
                "foo".into(),
                Type::named_entity_reference_from_str("U").into(),
            )]),
            Err(LubHelp::EntityRecord),
        );
    }

    fn rec_schema() -> ValidatorSchema {
        ValidatorSchema::from_schema_frag(
            json_schema::Fragment::from_json_value(serde_json::json!(
                {"": {
                    "entityTypes": {
                        "biz": {
                            "shape": {
                                "type": "Record",
                                "attributes": {
                                    "c": {"type": "Entity", "name": "biz"}
                                }
                            }
                        },
                        "fiz": {
                            "shape": {
                                "type": "Record",
                                "attributes": {
                                    "c": {"type": "Entity", "name": "fiz"}
                                }
                            }
                        }
                    },
                    "actions": {}
                }}
            ))
            .expect("Expected valid schema"),
            Extensions::all_available(),
        )
        .expect("Expected valid schema")
    }

    #[test]
    fn test_with_recursive_types() {
        assert_entity_lub(
            rec_schema(),
            ValidationMode::Strict,
            Type::named_entity_reference_from_str("biz"),
            Type::named_entity_reference_from_str("biz"),
            &["biz"],
            &[("c", Type::named_entity_reference_from_str("biz"))],
        );
        assert_entity_lub(
            rec_schema(),
            ValidationMode::Permissive,
            Type::named_entity_reference_from_str("biz"),
            Type::named_entity_reference_from_str("fiz"),
            &["biz", "fiz"],
            &[("c", Type::entity_lub(["biz", "fiz"]))],
        );
        assert_least_upper_bound(
            ValidationMode::Strict,
            Type::named_entity_reference_from_str("biz"),
            Type::named_entity_reference_from_str("fiz"),
            Err(LubHelp::EntityType),
        );
    }

    #[track_caller] // report the caller's location as the location of the panic, not the location in this function
    fn assert_type_display_roundtrip(ty: &Type) {
        // test that a common type declaration using this type roundtrips properly
        let type_str = format!("type T = {ty}; entity E {{ foo: T }};");
        println!("{type_str}");
        let (schema, _) =
            ValidatorSchema::from_cedarschema_str(&type_str, Extensions::all_available()).unwrap();
        assert_eq!(
            schema
                .get_entity_type(&EntityType::from_normalized_str("E").unwrap())
                .unwrap()
                .attr("foo")
                .unwrap()
                .attr_type
                .as_ref(),
            ty,
        );
    }

    #[test]
    fn type_display_roundtrip() {
        assert_type_display_roundtrip(&Type::primitive_boolean());
        assert_type_display_roundtrip(&Type::primitive_long());
        assert_type_display_roundtrip(&Type::primitive_string());
        assert_type_display_roundtrip(&Type::set(Type::primitive_boolean().into()));
        assert_type_display_roundtrip(&Type::set(Type::primitive_string().into()));
        assert_type_display_roundtrip(&Type::set(Type::primitive_long().into()));
        assert_type_display_roundtrip(&Type::closed_record_with_attributes(None));
        assert_type_display_roundtrip(&Type::closed_record_with_attributes([(
            "a".into(),
            AttributeType::required_attribute(Type::primitive_boolean().into()),
        )]));
        assert_type_display_roundtrip(&Type::closed_record_with_attributes([
            (
                "a".into(),
                AttributeType::required_attribute(Type::primitive_boolean().into()),
            ),
            (
                "b".into(),
                AttributeType::new(Type::primitive_long().into(), false),
            ),
        ]));
    }

    #[track_caller] // report the caller's location as the location of the panic, not the location in this function
    fn assert_displays_as(ty: &Type, repr: &str) {
        assert_eq!(
            ty.to_string(),
            repr,
            "Unexpected Display output for type {ty:?}"
        );
    }

    // Test display for types that don't roundtrip.
    #[test]
    fn test_type_display() {
        // Entity types don't roundtrip because the Cedar format type parser
        // checks that they are defined already, so we'd need to provide a
        // complete schema. TODO: the final stage of schema parsing already does
        // this. Can we remove duplicated checks from Cedar schema parsing?
        assert_displays_as(&Type::named_entity_reference_from_str("Foo"), "Foo");
        assert_displays_as(
            &Type::named_entity_reference_from_str("Foo::Bar"),
            "Foo::Bar",
        );
        assert_displays_as(
            &Type::named_entity_reference_from_str("Foo::Bar::Baz"),
            "Foo::Bar::Baz",
        );

        // These type aren't representable in a schema.
        assert_displays_as(&Type::Never, "__cedar::internal::Never");
        assert_displays_as(&Type::Bool(BoolType::True), "__cedar::internal::True");
        assert_displays_as(&Type::Bool(BoolType::False), "__cedar::internal::False");
        assert_displays_as(&Type::any_set(), "Set<__cedar::internal::Any>");
        assert_displays_as(
            &Type::any_entity_reference(),
            "__cedar::internal::AnyEntity",
        );
        assert_displays_as(
            &Type::least_upper_bound(
                &Type::named_entity_reference_from_str("Foo"),
                &Type::named_entity_reference_from_str("Bar"),
                ValidationMode::Permissive,
            )
            .expect("Expected a least upper bound to exist."),
            "__cedar::internal::Union<Bar, Foo>",
        );
    }

    #[test]
    #[cfg(feature = "ipaddr")]
    fn test_extension_type_display() {
        let ipaddr = Name::parse_unqualified_name("ipaddr").expect("should be a valid identifier");
        assert_type_display_roundtrip(&Type::extension(ipaddr));
    }

    #[test]
    #[cfg(feature = "extended-schema")]
    fn test_matches_name() {
        assert!(Type::is_primitive("Long"))
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;
    use cool_asserts::assert_matches;

    /// The recursions before memoization, copied from the previous version of this
    /// file, to test the memoized ones against.
    mod tree {
        use super::super::*;

        pub(super) fn is_subtype(ty0: &Type, ty1: &Type, mode: ValidationMode) -> bool {
            match (ty0, ty1) {
                // Never is a subtype of every type.
                (Type::Never, _) => true,

                (Type::Bool(BoolType::True | BoolType::False), Type::Bool(BoolType::AnyBool)) => {
                    true
                }
                (Type::Bool(b0), Type::Bool(b1)) => b0 == b1,

                (Type::Long, Type::Long) => true,
                (Type::String, Type::String) => true,

                // A set type is a subtype other set type when its element type is a subtype.
                (
                    Type::Set {
                        element_type: e_ty0,
                    },
                    Type::Set {
                        element_type: e_ty1,
                    },
                ) => match (e_ty0, e_ty1) {
                    (Some(e_ty0), Some(e_ty1)) => is_subtype(e_ty0, e_ty1, mode),
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => true,
                },

                (
                    Type::Record {
                        attrs: attrs0,
                        open_attributes: open0,
                    },
                    Type::Record {
                        attrs: attrs1,
                        open_attributes: open1,
                    },
                ) => {
                    // Closed attributes subtype open attributes. A record type with
                    // open attributes may contain a value that is not in a record
                    // type with closed attributes, so open attribute record types
                    // can never subtype closed attribute record types.
                    (!open0.is_open() || open1.is_open())
                    // When `ty1` has open attributes, width subtyping applies since
                    // there may be attributes in `ty0` that are not listed in
                    // `ty1`.  When `ty1` is closed, a subtype of `ty1` may not have
                    // any attributes that are not listed in `ty1`, so we apply
                    // depth subtyping only. We apply this same restriction in
                    // strict mode, i.e., strict mode applies depth subtyping but
                    // not width subtyping.
                        && ((open1.is_open() && !mode.is_strict() && attrs_is_subtype(attrs0, attrs1, mode))
                            || attrs_is_subtype_depth_only(attrs0, attrs1, mode))
                }

                (Type::Entity(e0), Type::Entity(e1)) => EntityKind::is_subtype(e0, e1, mode),

                // Subtypes between extension types only occurs when the extension
                // types are the same.
                (Type::ExtensionType { .. }, Type::ExtensionType { .. }) => ty0 == ty1,

                // If none of the above apply, then ty0 is not a subtype of ty1.
                _ => false,
            }
        }

        pub(super) fn least_upper_bound(
            ty0: &Type,
            ty1: &Type,
            mode: ValidationMode,
        ) -> Result<Type, LubHelp> {
            match (ty0, ty1) {
                _ if is_subtype(ty0, ty1, mode) => Ok(ty1.clone()),
                _ if is_subtype(ty1, ty0, mode) => Ok(ty0.clone()),

                (Type::Bool(_), Type::Bool(_)) => Ok(Type::primitive_boolean()),

                // `None` as an element type represents the top type for the set
                // element, so every other set is a subtype of set<None>, making a
                // least upper bound containing set<None> and another set type
                // equal to set<None>. This case should be impossible due to the
                // subtype checks in the first two match cases, but we handle it
                // explicitly as an alternative to panicking if it occurs.
                (Type::Set { element_type: None }, Type::Set { .. })
                | (Type::Set { .. }, Type::Set { element_type: None }) => {
                    Ok(Type::Set { element_type: None })
                }

                // The least upper bound of two set types is a set with
                // an element type that is the element type least upper bound.
                (
                    Type::Set {
                        element_type: Some(te0),
                    },
                    Type::Set {
                        element_type: Some(te1),
                    },
                ) => Ok(Type::set(least_upper_bound(te0, te1, mode)?.into())),

                (
                    Type::Record {
                        attrs: attrs0,
                        open_attributes: open0,
                    },
                    Type::Record {
                        attrs: attrs1,
                        open_attributes: open1,
                    },
                ) => {
                    let attrs = attrs_least_upper_bound(attrs0, attrs1, mode)?;

                    // Even though this function will never be called when the
                    // records are in a subtype relation, it is still possible that
                    // the LUB attribute set is the same the attribute key sets for
                    // `ty0` and `ty1`. This occurs when `ty0` and `ty1` have
                    // identical attribute keys sets with all corresponding
                    // attributes having a LUB while at least one pair of
                    // corresponding attributes is not in a subtype relation.
                    // E.g., Given `{a: true}` and `{a: false}`, the LUB is `{a: bool}`,
                    // and we know that `a` is the only attribute for this (closed)
                    // record even though neither is subtype of the other.
                    let open_attributes = if open0.is_open()
                        || open1.is_open()
                        || (!mode.is_strict() // In strict mode we know the key sets must be equal if a LUB exists, so we skip this check.
                            && attrs.keys().collect::<BTreeSet<_>>()
                                != (attrs0.keys().chain(attrs1.keys()).collect::<BTreeSet<_>>()))
                    {
                        OpenTag::OpenAttributes
                    } else {
                        OpenTag::ClosedAttributes
                    };
                    Ok(Type::Record {
                        attrs,
                        open_attributes,
                    })
                }

                (Type::Entity(e0), Type::Entity(e1)) => {
                    Ok(Type::Entity(EntityKind::least_upper_bound(e0, e1, mode)?))
                }

                (Type::Entity(_), Type::Record { .. }) | (Type::Record { .. }, Type::Entity(_)) => {
                    Err(LubHelp::EntityRecord)
                }
                _ => Err(LubHelp::None),
            }
        }

        pub(super) fn is_consistent_with(this: &Type, core_type: &CoreSchemaType) -> bool {
            match core_type {
                CoreSchemaType::Bool => matches!(this, Type::Bool(_)),
                CoreSchemaType::Long => matches!(this, Type::Long),
                CoreSchemaType::String => matches!(this, Type::String),
                CoreSchemaType::Set { element_ty } => {
                    matches!(this, Type::Set { element_type: Some(element_type) } if is_consistent_with(element_type, element_ty))
                }
                CoreSchemaType::EmptySet => {
                    // for any given validator Set type, there is some value (namely, the empty set)
                    // that could have the EmptySet CoreSchemaType and that validator Set type.
                    matches!(this, Type::Set { .. })
                }
                CoreSchemaType::Record {
                    attrs: core_attrs,
                    open_attrs: core_open,
                } => match this {
                    Type::Record {
                        attrs: self_attrs,
                        open_attributes: self_open,
                    } => {
                        core_attrs.iter().all(|(k, core_attr_ty)| {
                            match self_attrs.get_attr(k) {
                                Some(self_attr_ty) => {
                                    // both have the attribute, doesn't matter
                                    // if one or both consider it required or
                                    // optional
                                    is_consistent_with(
                                        &self_attr_ty.attr_type,
                                        core_attr_ty.schema_type(),
                                    )
                                }
                                None => {
                                    // core_attrs has the attribute, self_attrs does not.
                                    // if required in core_attrs, incompatible.
                                    // otherwise fine
                                    !core_attr_ty.is_required() || self_open.is_open()
                                }
                            }
                        }) && self_attrs.iter().all(|(k, self_attr_ty)| {
                            match core_attrs.get(k) {
                                Some(core_attr_ty) => {
                                    // both have the attribute, doesn't matter
                                    // if one or both consider it required or
                                    // optional
                                    is_consistent_with(
                                        &self_attr_ty.attr_type,
                                        core_attr_ty.schema_type(),
                                    )
                                }
                                None => {
                                    // self_attrs has the attribute, core_attrs does not.
                                    // if required in self_attrs, incompatible.
                                    // otherwise fine
                                    !self_attr_ty.is_required || *core_open
                                }
                            }
                        })
                    }
                    _ => false,
                },
                CoreSchemaType::Entity { ty: concrete_name } => match this {
                    Type::Entity(kind) => match kind {
                        EntityKind::Entity(lub) => {
                            lub.lub_elements.iter().any(|n| n == concrete_name)
                        }
                        EntityKind::AnyEntity => true,
                    },
                    _ => false,
                },
                CoreSchemaType::Extension { name } => {
                    matches!(this, Type::ExtensionType { name: n } if name == n)
                }
            }
        }

        pub(super) fn to_core(ty: Type) -> Result<CoreSchemaType, String> {
            match ty {
                Type::Never => Err("'Never' type is not representable in core::SchemaType".into()),
                Type::Bool(_) => Ok(CoreSchemaType::Bool),
                Type::Long => Ok(CoreSchemaType::Long),
                Type::String => Ok(CoreSchemaType::String),
                Type::Set {
                    element_type: Some(element_type),
                } => Ok(CoreSchemaType::Set {
                    element_ty: Box::new(to_core(element_type.as_ref().clone())?),
                }),
                Type::Set { element_type: None } => Ok(CoreSchemaType::EmptySet),
                Type::Entity(kind @ EntityKind::AnyEntity) => Err(format!(
                    "any-entity type is not representable in core::SchemaType: {kind:?}"
                )),
                Type::Record {
                    attrs,
                    open_attributes,
                } => Ok(CoreSchemaType::Record {
                    attrs: {
                        attrs
                            .iter()
                            .map(|(k, v)| {
                                let schema_type = to_core(v.attr_type.as_ref().clone())?;
                                Ok((
                                    k.clone(),
                                    match v.is_required {
                                        true => CoreAttributeType::required(schema_type),
                                        false => CoreAttributeType::optional(schema_type),
                                    },
                                ))
                            })
                            .collect::<Result<_, String>>()?
                    },
                    open_attrs: open_attributes.is_open(),
                }),
                Type::Entity(EntityKind::Entity(lub)) => match lub.into_single_entity() {
                    Some(name) => Ok(CoreSchemaType::Entity { ty: name }),
                    None => Err(
                        "non-singleton LUB type is not representable in core::SchemaType"
                            .to_string(),
                    ),
                },
                Type::ExtensionType { name } => Ok(CoreSchemaType::Extension { name }),
            }
        }

        fn attrs_is_subtype(this: &Attributes, other: &Attributes, mode: ValidationMode) -> bool {
            other.attrs.iter().all(|(k, other_ty)| {
                this.attrs
                    .get(k)
                    .map(|this_ty| attr_is_subtype(this_ty, other_ty, mode))
                    .unwrap_or(false)
            })
        }

        fn attrs_is_subtype_depth_only(
            this: &Attributes,
            other: &Attributes,
            mode: ValidationMode,
        ) -> bool {
            other.attrs.len() == this.attrs.len() && attrs_is_subtype(this, other, mode)
        }

        fn attrs_least_upper_bound(
            attrs0: &Attributes,
            attrs1: &Attributes,
            mode: ValidationMode,
        ) -> Result<Attributes, LubHelp> {
            let lubs = attrs0.attrs.iter().map(|(attr, ty0)| {
                let ty1 = attrs1.attrs.get(attr).ok_or(LubHelp::RecordWidth)?;
                Ok((attr.clone(), attr_least_upper_bound(ty0, ty1, mode)?))
            });
            if mode.is_strict() {
                if attrs0.attrs.len() != attrs1.attrs.len() {
                    return Err(LubHelp::RecordWidth);
                }
                lubs.collect::<Result<Vec<_>, _>>()
                    .map(Attributes::with_attributes)
            } else {
                Ok(Attributes::with_attributes(
                    lubs.flat_map(|r: Result<_, LubHelp>| r),
                ))
            }
        }

        fn attr_least_upper_bound(
            ty0: &AttributeType,
            ty1: &AttributeType,
            mode: ValidationMode,
        ) -> Result<AttributeType, LubHelp> {
            least_upper_bound(&ty0.attr_type, &ty1.attr_type, mode).and_then(|lub| {
                let is_lub_required = ty0.is_required() && ty1.is_required();
                if mode.is_strict() && ty0.is_required() != ty1.is_required() {
                    Err(LubHelp::AttributeQualifier)
                } else {
                    Ok(AttributeType::new(lub.into(), is_lub_required))
                }
            })
        }

        fn attr_is_subtype(ty0: &AttributeType, ty1: &AttributeType, mode: ValidationMode) -> bool {
            let qualifier_subtype = if mode.is_strict() {
                ty0.is_required() == ty1.is_required()
            } else {
                ty0.is_required() || !ty1.is_required()
            };
            qualifier_subtype && is_subtype(&ty0.attr_type, &ty1.attr_type, mode)
        }

        /// `Type` without sharing. The constructors and fields are in the same
        /// order as in `Type`.
        #[derive(PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        pub(super) enum Derived {
            Never,
            Bool(BoolType),
            Long,
            String,
            Entity(EntityKind),
            Set(Option<Box<Derived>>),
            Record(BTreeMap<SmolStr, DerivedAttr>, OpenTag),
            Ext(Name),
        }

        /// `AttributeType` without sharing.
        #[derive(PartialOrd, Ord, Educe, Debug)]
        #[educe(PartialEq, Eq, Hash)]
        pub(super) struct DerivedAttr {
            ty: Derived,
            is_required: bool,
            #[cfg(feature = "extended-schema")]
            #[educe(PartialEq(ignore), Hash(ignore))]
            loc: Option<Loc>,
        }

        pub(super) fn derived(ty: &Type) -> Derived {
            match ty {
                Type::Never => Derived::Never,
                Type::Bool(b) => Derived::Bool(b.clone()),
                Type::Long => Derived::Long,
                Type::String => Derived::String,
                Type::Entity(k) => Derived::Entity(k.clone()),
                Type::Set { element_type } => {
                    Derived::Set(element_type.as_ref().map(|t| Box::new(derived(t))))
                }
                Type::Record {
                    attrs,
                    open_attributes,
                } => Derived::Record(
                    attrs
                        .iter()
                        .map(|(k, v)| {
                            let attr = DerivedAttr {
                                ty: derived(&v.attr_type),
                                is_required: v.is_required,
                                #[cfg(feature = "extended-schema")]
                                loc: v.loc.clone(),
                            };
                            (k.clone(), attr)
                        })
                        .collect(),
                    *open_attributes,
                ),
                Type::ExtensionType { name } => Derived::Ext(name.clone()),
            }
        }
    }

    /// `T0 = {a: leaf}` and `Ti = {a: T(i-1), b: T(i-1)}`, with sharing.
    fn shared_chain(n: usize, leaf: Type) -> Type {
        let mut ty = Type::record_with_required_attributes(
            [("a".into(), Arc::new(leaf))],
            OpenTag::ClosedAttributes,
        );
        for _ in 0..n {
            let child = Arc::new(ty);
            ty = Type::record_with_required_attributes(
                [("a".into(), Arc::clone(&child)), ("b".into(), child)],
                OpenTag::ClosedAttributes,
            );
        }
        ty
    }

    /// A copy of `ty` that shares no records.
    fn unshare(ty: &Type) -> Type {
        match ty {
            Type::Set {
                element_type: Some(element_type),
            } => Type::set(Arc::new(unshare(element_type))),
            Type::Record {
                attrs,
                open_attributes,
            } => Type::Record {
                attrs: Attributes::with_attributes(attrs.iter().map(|(k, v)| {
                    (
                        k.clone(),
                        AttributeType {
                            attr_type: Arc::new(unshare(&v.attr_type)),
                            ..v.clone()
                        },
                    )
                })),
                open_attributes: *open_attributes,
            },
            _ => ty.clone(),
        }
    }

    fn hash_of(ty: &Type) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        ty.hash(&mut hasher);
        hasher.finish()
    }

    /// A xorshift generator, so that the property test is deterministic.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    /// Random types up to depth 3. Children are picked from the types made so
    /// far, so the types share records, and some are unshared copies.
    fn random_types(rng: &mut Rng) -> Vec<Type> {
        let mut tys = vec![
            Type::Never,
            Type::singleton_boolean(true),
            Type::singleton_boolean(false),
            Type::primitive_boolean(),
            Type::primitive_long(),
            Type::primitive_string(),
            Type::entity_lub(["A"]),
            Type::entity_lub(["B"]),
            Type::entity_lub(["A", "B"]),
            Type::any_entity_reference(),
            Type::extension("decimal".parse().unwrap()),
            Type::any_set(),
        ];
        let mut depth = vec![0; tys.len()];
        for _ in 0..40 {
            let i = rng.below(tys.len());
            let (ty, d) = match rng.below(5) {
                0 => (Type::set(Arc::new(tys[i].clone())), depth[i]),
                1 => (unshare(&tys[i]), depth[i]),
                _ => {
                    let mut d = 0;
                    let mut attrs: Vec<(SmolStr, AttributeType)> = Vec::new();
                    for k in ["a", "b", "c"] {
                        if rng.below(3) > 0 {
                            let j = rng.below(tys.len());
                            d = d.max(depth[j]);
                            let required = rng.below(3) > 0;
                            let attr = AttributeType::new(Arc::new(tys[j].clone()), required);
                            #[cfg(feature = "extended-schema")]
                            let attr = AttributeType {
                                loc: (rng.below(3) > 0).then(|| Loc::new(rng.below(2), "a")),
                                ..attr
                            };
                            attrs.push((k.into(), attr));
                        }
                    }
                    let open = if rng.below(4) == 0 {
                        OpenTag::OpenAttributes
                    } else {
                        OpenTag::ClosedAttributes
                    };
                    (Type::record_with_attributes(attrs, open), d + 1)
                }
            };
            if d <= 3 {
                tys.push(ty);
                depth.push(d);
            }
        }
        tys
    }

    #[test]
    fn memoized_recursions_agree_with_tree_recursions() {
        for seed in 1..=20 {
            let tys = random_types(&mut Rng(seed));
            let cores: Vec<_> = tys
                .iter()
                .filter_map(|t| tree::to_core(t.clone()).ok())
                .collect();
            for t0 in &tys {
                assert_eq!(t0.to_core_schema_type(), tree::to_core(t0.clone()));
                for core in &cores {
                    assert_eq!(
                        t0.is_consistent_with(core),
                        tree::is_consistent_with(t0, core)
                    );
                }
                for t1 in &tys {
                    let (d0, d1) = (tree::derived(t0), tree::derived(t1));
                    assert_eq!(t0 == t1, d0 == d1);
                    assert_eq!(t0.cmp(t1), d0.cmp(&d1));
                    if t0 == t1 {
                        assert_eq!(hash_of(t0), hash_of(t1));
                    }
                    for mode in [ValidationMode::Strict, ValidationMode::Permissive] {
                        assert_eq!(
                            Type::is_subtype(t0, t1, mode),
                            tree::is_subtype(t0, t1, mode),
                            "{t0} <: {t1} in {mode:?}"
                        );
                        assert_eq!(
                            Type::least_upper_bound(t0, t1, mode).map(|t| tree::derived(&t)),
                            tree::least_upper_bound(t0, t1, mode).map(|t| tree::derived(&t)),
                            "lub of {t0} and {t1} in {mode:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn deep_sharing_is_polynomial() {
        let n = 60;
        let t = shared_chain(n, Type::primitive_long());
        // `u` shares no records with `t`.
        let u = shared_chain(n, Type::primitive_long());
        let w = shared_chain(n, Type::primitive_string());

        assert_eq!(t, u);
        assert_ne!(t, w);
        assert_eq!(t.cmp(&u), std::cmp::Ordering::Equal);
        assert_ne!(t.cmp(&w), std::cmp::Ordering::Equal);
        assert_eq!(hash_of(&t), hash_of(&u));
        for mode in [ValidationMode::Strict, ValidationMode::Permissive] {
            assert!(Type::is_subtype(&t, &u, mode));
            assert!(!Type::is_subtype(&t, &w, mode));
            assert_eq!(Type::least_upper_bound(&t, &u, mode), Ok(u.clone()));
        }
        assert_matches!(
            Type::least_upper_bound(&t, &w, ValidationMode::Strict),
            Err(_)
        );
        // The permissive lub drops the leaves and is shared like `t` and `w`.
        let lub = Type::least_upper_bound(&t, &w, ValidationMode::Permissive).unwrap();
        let mut nodes = HashSet::new();
        let mut stack = vec![&lub];
        while let Some(ty) = stack.pop() {
            if let Type::Record { attrs, .. } = ty {
                if nodes.insert(attrs.id()) {
                    stack.extend(attrs.iter().map(|(_, a)| a.attr_type.as_ref()));
                }
            }
        }
        assert_eq!(nodes.len(), n + 1);

        let core = t.to_core_schema_type().unwrap();
        assert!(t.is_consistent_with(&core));
        let mut core_nodes = HashSet::new();
        let mut stack = vec![&core];
        while let Some(ty) = stack.pop() {
            if let CoreSchemaType::Record { attrs, .. } = ty {
                if core_nodes.insert(std::ptr::from_ref(attrs)) {
                    stack.extend(attrs.values().map(|a| a.schema_type()));
                }
            }
        }
        assert_eq!(core_nodes.len(), n + 1);
    }
}
