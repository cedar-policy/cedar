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

//! Defines partial values, values where individual record attributes may be partially known.

use std::{borrow::Cow, collections::BTreeMap, sync::Arc};

use smol_str::SmolStr;

use crate::ast::{self, EntityUID, Value};
use crate::entities::conformance::{validate_euids_in_partial_value, ValidateEuidError};
use crate::entities::Schema;
use crate::tpe::evaluator::normalize_ext_value;
use crate::tpe::residual::Residual;
use crate::validator::types::{AttributeType, Attributes, Type};
use crate::validator::ValidatorSchema;

/// Possibly-partial information about an attribute (or tag).
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AttrState {
    /// The attribute exists and its value is fully known
    Value(Value),
    /// The attribute exists and is a record, of which only part is known
    PartialRecord(PartialRecord),
    /// The attribute exists but its value is unknown
    Present,
    /// The attribute is known not to exist
    Absent,
    /// Whether the attribute exists at all is unknown
    Unknown,
}

impl AttrState {
    pub(crate) fn try_decide_exists(&self) -> Option<bool> {
        match self {
            AttrState::Value(_) | AttrState::PartialRecord(_) | AttrState::Present => Some(true),
            AttrState::Absent => Some(false),
            AttrState::Unknown => None,
        }
    }

    /// The partial information about an attribute implied by its declared type.
    ///
    /// Note that for an attribute of an entity, we need to know that the entity exists before we
    /// can trust that `Present` means the attribute is there.
    pub(crate) fn from_declared(declared: Option<&AttributeType>) -> Self {
        match declared {
            // Declared as required, so we can assume it exists
            Some(at) if at.is_required => AttrState::Present,
            // Declared as optional, so we can't assume anything
            Some(_) => AttrState::Unknown,
            // Not declared, so we can assume it doesn't exist
            None => AttrState::Absent,
        }
    }

    /// Validate every entity UID appearing in the known parts of this attribute
    pub(crate) fn validate_euids(&self, schema: &impl Schema) -> Result<(), ValidateEuidError> {
        match self {
            AttrState::Value(v) => {
                validate_euids_in_partial_value(schema, &ast::PartialValue::from(v.clone()))
            }
            AttrState::PartialRecord(r) => r.validate_euids(schema),
            AttrState::Present | AttrState::Absent | AttrState::Unknown => Ok(()),
        }
    }

    /// Is this state consistent with the concrete attribute value
    ///
    /// `Some(v)` is an attribute with that value. `None` represents an attribute that does not exist.
    fn check_consistency(&self, other: Option<&Value>) -> bool {
        match (self, other) {
            (AttrState::Value(v), Some(c)) => v == c,
            (AttrState::PartialRecord(r), Some(c)) => match c.get_as_record() {
                Ok(m) => r.check_consistency(m),
                Err(_) => false,
            },
            (AttrState::Present, Some(_)) => true,
            (AttrState::Absent, None) => true,
            (AttrState::Unknown, _) => true,
            _ => false,
        }
    }

    /// Get `self` as a value of type `ty`, if it is fully known
    fn as_value_at(&self, ty: &Type) -> Option<Value> {
        match self {
            AttrState::Value(v) => Some(v.clone()),
            AttrState::PartialRecord(r) => r.as_value_at(ty),
            AttrState::Present | AttrState::Absent | AttrState::Unknown => None,
        }
    }

    /// Reduce a resolved attribute state to a residual of type `ty`.
    ///
    /// If we have a fully known value, return this as a concrete residual. Otherwise, use `self_`
    /// to build a residual, assuming it is semantically equivalent.
    pub(crate) fn to_residual(&self, ty: &Type, self_: impl FnOnce() -> Residual) -> Residual {
        match self {
            AttrState::Absent => Residual::Error(ty.clone()),
            _ => concrete_or(self.as_value_at(ty), ty, self_),
        }
    }
}

/// A concrete residual of type `ty` for `value` if it is known, otherwise `self_()`
fn concrete_or(value: Option<Value>, ty: &Type, self_: impl FnOnce() -> Residual) -> Residual {
    match value {
        Some(value) => Residual::Concrete {
            value: normalize_ext_value(value),
            ty: ty.clone(),
        },
        None => self_(),
    }
}

/// Does the concrete record `attrs` lack an attribute declared in `attr_tys`, at any depth?
fn omits_declared(attrs: &BTreeMap<SmolStr, Value>, attr_tys: &Attributes) -> bool {
    attr_tys
        .iter()
        .any(|(k, at)| match (attrs.get(k), at.attr_type.as_ref()) {
            (None, _) => true,
            (Some(v), Type::Record { attrs: atys, .. }) => {
                v.get_as_record().is_ok_and(|m| omits_declared(m, atys))
            }
            _ => false,
        })
}

/// A record in which individual attributes may be unknown.
///
/// Attributes that the map does not mention are assumed to be [`AttrState::Unknown`].
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct PartialRecord(Arc<BTreeMap<SmolStr, AttrState>>);

impl FromIterator<(SmolStr, AttrState)> for PartialRecord {
    fn from_iter<T: IntoIterator<Item = (SmolStr, AttrState)>>(iter: T) -> Self {
        PartialRecord(Arc::new(iter.into_iter().collect()))
    }
}

impl PartialRecord {
    /// Construct an empty `PartialRecord`
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The state of `attr` in this record.
    ///
    /// Any attribute the record does not list is `Unknown`.
    pub(crate) fn attr(&self, attr: &str) -> &AttrState {
        self.0.get(attr).unwrap_or(&AttrState::Unknown)
    }

    /// The attributes this record explicitly states
    pub(crate) fn attrs(&self) -> impl Iterator<Item = (&SmolStr, &AttrState)> {
        self.0.iter()
    }

    /// The state of `attr`, informed by the record's declared attribute types
    ///
    /// An attribute not explicitly in the record has partial information based on what we can infer
    /// from the attribute types.
    pub(crate) fn resolve_attr(&self, attr: &str, attr_tys: &Attributes) -> Cow<'_, AttrState> {
        match self.attr(attr) {
            // The record says nothing, so recover what the declared type implies.
            AttrState::Unknown => Cow::Owned(AttrState::from_declared(attr_tys.get_attr(attr))),
            state => Cow::Borrowed(state),
        }
    }

    /// Convert this record into a residual of type `ty`
    ///
    /// If the record is fully known at `ty`, return it as a concrete residual. Otherwise, use
    /// `self_` to build a residual, assuming it is semantically equivalent.
    pub(crate) fn to_residual(&self, ty: &Type, self_: impl FnOnce() -> Residual) -> Residual {
        concrete_or(self.as_value_at(ty), ty, self_)
    }

    /// Get `self` as a record value of type `ty`, if it is fully known
    ///
    /// `ty` is required to determine if a partial record knows all declared attributes.
    fn as_value_at(&self, ty: &Type) -> Option<Value> {
        let Type::Record { attrs, .. } = ty else {
            return None;
        };
        self.as_values(attrs).map(|m| Value::record(m, None))
    }

    /// Convert to a concrete record, if every attribute declared in `attr_tys` is stated and every
    /// stated attribute is concrete
    fn as_values(&self, attr_tys: &Attributes) -> Option<BTreeMap<SmolStr, Value>> {
        if attr_tys.keys().any(|k| !self.0.contains_key(k)) {
            return None;
        }
        let mut values = BTreeMap::new();
        for (k, state) in self.attrs() {
            // `Absent` is concrete but contributes no attribute.
            if matches!(state, AttrState::Absent) {
                continue;
            }
            let value = state.as_value_at(&attr_tys.get_attr(k)?.attr_type)?;
            values.insert(k.clone(), value);
        }
        Some(values)
    }

    /// Build a partial record from a fully concrete record of type `attr_tys`.
    ///
    /// Concrete records are closed, so a declared attribute the record lacks is `Absent`, including
    /// in nested records. Other attributes are `Value`. This uses `attr_tys` to populate absent
    /// attributes; it does not typecheck the values.
    pub(crate) fn from_concrete_record(
        attrs: &BTreeMap<SmolStr, Value>,
        attr_tys: &Attributes,
    ) -> Self {
        attrs
            .iter()
            .map(|(k, v)| {
                let state = match (
                    v.get_as_record(),
                    attr_tys.get_attr(k).map(|at| at.attr_type.as_ref()),
                ) {
                    (Ok(m), Some(Type::Record { attrs: atys, .. })) if omits_declared(m, atys) => {
                        AttrState::PartialRecord(Self::from_concrete_record(m, atys))
                    }
                    _ => AttrState::Value(v.clone()),
                };
                (k.clone(), state)
            })
            .chain(
                attr_tys
                    .iter()
                    .filter(|(k, _)| !attrs.contains_key(*k))
                    .map(|(k, _)| (k.clone(), AttrState::Absent)),
            )
            .collect()
    }

    /// The concrete context for a specific action represented as a partial record
    ///
    /// If the action has no declared context type, request validation reports that, so the
    /// context is converted without marking any attribute absent.
    pub fn concrete_context_for_action(
        attrs: &BTreeMap<SmolStr, Value>,
        action: &EntityUID,
        schema: &ValidatorSchema,
    ) -> Self {
        match schema.context_type(action) {
            Some(Type::Record { attrs: atys, .. }) => Self::from_concrete_record(attrs, atys),
            _ => Self::from_concrete_record(attrs, &Attributes::default()),
        }
    }

    pub(crate) fn validate_euids(&self, schema: &impl Schema) -> Result<(), ValidateEuidError> {
        self.attrs()
            .try_for_each(|(_, attr)| attr.validate_euids(schema))
    }

    /// Check whether this partial record is consistent with a concrete record.
    ///
    /// This is checking consistency, not validity. To guarantee TPE soundness we must also check
    /// that `other` is valid with respect to its expected type.
    pub(crate) fn check_consistency(&self, other: &BTreeMap<SmolStr, Value>) -> bool {
        self.attrs()
            .all(|(k, attr)| attr.check_consistency(other.get(k)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::types::{AttributeType, Attributes, OpenTag};
    use rstest::rstest;

    fn long_attrs(required: impl IntoIterator<Item = &'static str>) -> Attributes {
        Attributes::with_attributes(required.into_iter().map(|k| {
            (
                k.into(),
                AttributeType::required_attribute(Arc::new(Type::primitive_long())),
            )
        }))
    }

    #[test]
    fn from_concrete_map_marks_missing_declared_absent() {
        let map = BTreeMap::from_iter([("a".into(), Value::from(1))]);
        let rec = PartialRecord::from_concrete_record(&map, &long_attrs(["a", "b"]));
        assert_eq!(rec.attr("a"), &AttrState::Value(Value::from(1)));
        assert_eq!(rec.attr("b"), &AttrState::Absent);
    }

    #[test]
    fn from_concrete_map_keeps_undeclared_attr() {
        let map = BTreeMap::from_iter([
            ("declared".into(), Value::from(1)),
            ("undeclared".into(), Value::from(2)),
        ]);
        let rec = PartialRecord::from_concrete_record(&map, &long_attrs(["declared"]));
        assert_eq!(rec.attr("undeclared"), &AttrState::Value(Value::from(2)));
        assert_eq!(rec.as_values(&long_attrs(["declared"])), None);
    }

    #[test]
    fn from_concrete_map_does_not_split_nested_record() {
        let inner = Value::record([("inner", Value::from(1))], None);
        let map = BTreeMap::from_iter([("outer".into(), inner.clone())]);
        let attrs = Attributes::with_attributes([(
            "outer".into(),
            AttributeType::required_attribute(Arc::new(Type::record_with_required_attributes(
                [("inner".into(), Arc::new(Type::primitive_long()))],
                OpenTag::ClosedAttributes,
            ))),
        )]);
        let rec = PartialRecord::from_concrete_record(&map, &attrs);
        assert_eq!(rec.attr("outer"), &AttrState::Value(inner));
    }

    #[test]
    fn from_concrete_map_marks_missing_nested_absent() {
        let inner = Value::record([("a", Value::from(1))], None);
        let map = BTreeMap::from_iter([("outer".into(), inner.clone())]);
        let outer_ty = Type::record_with_required_attributes(
            [
                ("a".into(), Arc::new(Type::primitive_long())),
                ("b".into(), Arc::new(Type::primitive_long())),
            ],
            OpenTag::ClosedAttributes,
        );
        let attrs = Attributes::with_attributes([(
            "outer".into(),
            AttributeType::required_attribute(Arc::new(outer_ty.clone())),
        )]);
        let rec = PartialRecord::from_concrete_record(&map, &attrs);
        assert_eq!(
            rec.attr("outer"),
            &AttrState::PartialRecord(PartialRecord::from_iter([
                ("a".into(), AttrState::Value(Value::from(1))),
                ("b".into(), AttrState::Absent),
            ]))
        );
        assert_eq!(rec.attr("outer").as_value_at(&outer_ty), Some(inner));
    }

    #[test]
    fn as_values_requires_every_declared_attr_decided() {
        let attrs = long_attrs(["a", "b"]);
        let rec = PartialRecord::from_iter([("a".into(), AttrState::Value(Value::from(1)))]);
        assert_eq!(rec.as_values(&attrs), None);

        let rec = PartialRecord::from_iter([
            ("a".into(), AttrState::Value(Value::from(1))),
            ("b".into(), AttrState::Absent),
        ]);
        assert_eq!(
            rec.as_values(&attrs),
            Some(BTreeMap::from_iter([("a".into(), Value::from(1))]))
        );
    }

    #[test]
    fn as_values_folds_nested_partial_record() {
        let inner_ty = Type::record_with_required_attributes(
            [("inner".into(), Arc::new(Type::primitive_long()))],
            OpenTag::ClosedAttributes,
        );
        let attrs = Attributes::with_attributes([(
            "outer".into(),
            AttributeType::required_attribute(Arc::new(inner_ty)),
        )]);
        let inner = PartialRecord::from_iter([("inner".into(), AttrState::Value(Value::from(1)))]);
        let rec = PartialRecord::from_iter([("outer".into(), AttrState::PartialRecord(inner))]);
        assert_eq!(
            rec.as_values(&attrs),
            Some(BTreeMap::from_iter([(
                "outer".into(),
                Value::record([("inner", Value::from(1))], None)
            )]))
        );
    }

    /// Each state of attribute `attr` against the concrete record `{a: 1}`.
    #[rstest]
    #[case::equal_value("a", AttrState::Value(Value::from(1)), true)]
    #[case::different_value("a", AttrState::Value(Value::from(2)), false)]
    #[case::present("a", AttrState::Present, true)]
    #[case::absent_but_exists("a", AttrState::Absent, false)]
    #[case::unknown("a", AttrState::Unknown, true)]
    #[case::absent_and_missing("b", AttrState::Absent, true)]
    #[case::present_but_missing("b", AttrState::Present, false)]
    fn check_consistency_per_state(
        #[case] attr: &str,
        #[case] state: AttrState,
        #[case] expected: bool,
    ) {
        let concrete = BTreeMap::from_iter([("a".into(), Value::from(1))]);
        let rec = PartialRecord::from_iter([(attr.into(), state)]);
        assert_eq!(rec.check_consistency(&concrete), expected);
    }

    #[test]
    fn check_consistency_value_record_is_exact() {
        let concrete = BTreeMap::from_iter([(
            "a".into(),
            Value::record([("x", Value::from(1)), ("y", Value::from(2))], None),
        )]);
        let rec = PartialRecord::from_iter([(
            "a".into(),
            AttrState::Value(Value::record([("x", Value::from(1))], None)),
        )]);
        assert!(!rec.check_consistency(&concrete));

        // The same partial knowledge stated as a `PartialRecord` *is* consistent.
        let rec = PartialRecord::from_iter([(
            "a".into(),
            AttrState::PartialRecord(PartialRecord::from_iter([(
                "x".into(),
                AttrState::Value(Value::from(1)),
            )])),
        )]);
        assert!(rec.check_consistency(&concrete));
    }

    #[test]
    fn resolve_attr_recovers_omitted_attr_from_type() {
        let attrs = Attributes::with_required_attributes([(
            "req".into(),
            Arc::new(Type::primitive_long()),
        )]);
        let rec = PartialRecord::new();
        assert_eq!(*rec.resolve_attr("req", &attrs), AttrState::Present);
        assert_eq!(*rec.resolve_attr("undeclared", &attrs), AttrState::Absent);
    }
}
