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

use std::{collections::BTreeMap, sync::Arc};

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
    /// The attribute exists (if and only if the parent record or entity exists), but its value is
    /// unknown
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
    pub(crate) fn from_declared(declared: Option<&AttributeType>) -> Self {
        match declared {
            // Declared as required, so it exists (if the parent does)
            Some(at) if at.is_required => AttrState::Present,
            // Declared as optional, so it may or may not exist
            Some(_) => AttrState::Unknown,
            // Not declared, so validation guarantees that it doesn't exist
            None => AttrState::Absent,
        }
    }

    /// Close any record in this state against its declared type `ty`.
    ///
    /// A partial record is closed as by [`PartialRecord::close`]. A concrete record value that
    /// omits a declared attribute, at any depth, becomes a closed partial record that lists it as
    /// `Absent`, as [`PartialRecord::from_concrete_record`] does.
    pub(crate) fn close(&mut self, ty: &Type) {
        let Type::Record { attrs: atys, .. } = ty else {
            return;
        };
        match self {
            AttrState::PartialRecord(r) => *r = r.close(atys),
            AttrState::Value(v) => {
                if let Ok(m) = v.get_as_record() {
                    if omits_declared(m, atys) {
                        *self =
                            AttrState::PartialRecord(PartialRecord::from_concrete_record(m, atys));
                    }
                }
            }
            AttrState::Present | AttrState::Absent | AttrState::Unknown => {}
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
    /// A concrete residual if fully known at `ty`; an error residual if `Absent`; otherwise
    /// `self_()`, which must be equivalent.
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
/// An attribute that the map does not mention is [`AttrState::Absent`] if the record is closed and
/// [`AttrState::Unknown`] if it is open. User-built records start open; concrete data and
/// `PartialRecord::close` give closed ones.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct PartialRecord {
    attrs: Arc<BTreeMap<SmolStr, AttrState>>,
    closed: bool,
}

impl FromIterator<(SmolStr, AttrState)> for PartialRecord {
    fn from_iter<T: IntoIterator<Item = (SmolStr, AttrState)>>(iter: T) -> Self {
        PartialRecord {
            attrs: Arc::new(iter.into_iter().collect()),
            closed: false,
        }
    }
}

impl PartialRecord {
    /// A record about which nothing is known: it lists no attributes and is open, so every
    /// attribute is `Unknown` until the schema is applied
    pub fn unknown() -> Self {
        Self::default()
    }

    /// Construct a closed `PartialRecord`, where any attribute not in `attrs` is `Absent`
    pub(crate) fn closed(attrs: impl IntoIterator<Item = (SmolStr, AttrState)>) -> Self {
        PartialRecord {
            attrs: Arc::new(attrs.into_iter().collect()),
            closed: true,
        }
    }

    /// Is this record closed, i.e., is any attribute it does not list `Absent`?
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The state of `attr` in this record.
    ///
    /// Any attribute the record does not list is `Absent` if the record is closed, and `Unknown`
    /// otherwise.
    pub fn attr(&self, attr: &str) -> &AttrState {
        match self.attrs.get(attr) {
            Some(state) => state,
            None if self.closed => &AttrState::Absent,
            None => &AttrState::Unknown,
        }
    }

    /// Close this record against its declared attribute types `attr_tys`.
    ///
    /// If the record is open, each declared attribute it does not list is filled in from its type:
    /// `Present` if it is required and `Unknown` if it is optional. If it is already closed, the
    /// declared attributes it does not list are `Absent`. Either way, unlisted undeclared attributes
    /// become `Absent`, a listed `Unknown` on a required attribute becomes `Present`, and the
    /// attributes it lists are closed as by [`AttrState::close`].
    pub(crate) fn close(&self, attr_tys: &Attributes) -> Self {
        let mut attrs = (*self.attrs).clone();
        for (k, at) in attr_tys.iter() {
            match attrs.get_mut(k) {
                None if self.closed => {
                    attrs.insert(k.clone(), AttrState::Absent);
                }
                None => {
                    attrs.insert(k.clone(), AttrState::from_declared(Some(at)));
                }
                // The record exists, so a required attribute does too.
                Some(state @ AttrState::Unknown) if at.is_required => *state = AttrState::Present,
                Some(state) => state.close(&at.attr_type),
            }
        }
        Self::closed(attrs)
    }

    /// Close the record in each value of this record against `ty`, keeping the same set of keys
    /// and leaving it open or closed as it is. Used for tags, which share one declared type.
    pub(crate) fn close_values(&self, ty: &Type) -> Self {
        let mut attrs = (*self.attrs).clone();
        attrs.values_mut().for_each(|state| state.close(ty));
        PartialRecord {
            attrs: Arc::new(attrs),
            closed: self.closed,
        }
    }

    /// The attributes this record explicitly states
    pub fn attrs(&self) -> impl Iterator<Item = (&SmolStr, &AttrState)> {
        self.attrs.iter()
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
        if attr_tys.keys().any(|k| !self.attrs.contains_key(k)) {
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
        Self::closed(
            attrs
                .iter()
                .map(|(k, v)| (k.clone(), AttrState::Value(v.clone()))),
        )
        .close(attr_tys)
    }

    /// The concrete context for a specific action represented as a partial record
    ///
    /// If the action has no declared context type, request validation reports that, so the
    /// context is converted as a closed record without declared attributes.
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
    /// This is checking consistency, not validity. To guarantee TPE soundness the caller must also
    /// check that `other` is valid with respect to its expected type.
    pub(crate) fn check_consistency(&self, other: &BTreeMap<SmolStr, Value>) -> bool {
        self.attrs()
            .all(|(k, attr)| attr.check_consistency(other.get(k)))
            // An attribute a closed record does not list is absent.
            && (!self.closed || other.keys().all(|k| self.attrs.contains_key(k)))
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
            &AttrState::PartialRecord(PartialRecord::closed([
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

    /// Attributes `req: Long`, `opt?: Long`, and `rec: { x: Long, y?: Long }`
    fn close_test_attrs() -> Attributes {
        let inner_ty = Type::record_with_attributes(
            [
                (
                    "x".into(),
                    AttributeType::required_attribute(Arc::new(Type::primitive_long())),
                ),
                (
                    "y".into(),
                    AttributeType::optional_attribute(Arc::new(Type::primitive_long())),
                ),
            ],
            OpenTag::ClosedAttributes,
        );
        Attributes::with_attributes([
            (
                "req".into(),
                AttributeType::required_attribute(Arc::new(Type::primitive_long())),
            ),
            (
                "opt".into(),
                AttributeType::optional_attribute(Arc::new(Type::primitive_long())),
            ),
            (
                "rec".into(),
                AttributeType::required_attribute(Arc::new(inner_ty)),
            ),
        ])
    }

    #[test]
    fn close_fills_in_from_declared_types() {
        let rec = PartialRecord::from_iter([(
            "rec".into(),
            AttrState::PartialRecord(PartialRecord::unknown()),
        )])
        .close(&close_test_attrs());
        assert!(rec.is_closed());
        assert_eq!(rec.attr("req"), &AttrState::Present);
        assert_eq!(rec.attr("opt"), &AttrState::Unknown);
        assert_eq!(rec.attr("undeclared"), &AttrState::Absent);
        assert_eq!(
            rec.attr("rec"),
            &AttrState::PartialRecord(PartialRecord::closed([
                ("x".into(), AttrState::Present),
                ("y".into(), AttrState::Unknown),
            ]))
        );
    }

    /// A listed `Unknown` on a required attribute becomes `Present`, since the record exists.
    #[test]
    fn close_makes_listed_unknown_required_present() {
        let rec = PartialRecord::from_iter([
            ("req".into(), AttrState::Unknown),
            ("opt".into(), AttrState::Unknown),
        ])
        .close(&close_test_attrs());
        assert_eq!(rec.attr("req"), &AttrState::Present);
        assert_eq!(rec.attr("opt"), &AttrState::Unknown);
    }

    /// Closing an already-closed record keeps the attributes it omits absent.
    #[test]
    fn close_keeps_closed_record_closed() {
        let rec =
            PartialRecord::closed([("req".into(), AttrState::Present)]).close(&close_test_attrs());
        assert_eq!(rec.attr("req"), &AttrState::Present);
        assert_eq!(rec.attr("opt"), &AttrState::Absent);
    }

    /// An open record nested in a closed one is still filled in from its type.
    #[test]
    fn close_fills_open_record_nested_in_closed() {
        let rec = PartialRecord::closed([(
            "rec".into(),
            AttrState::PartialRecord(PartialRecord::unknown()),
        )])
        .close(&close_test_attrs());
        assert_eq!(
            rec.attr("rec"),
            &AttrState::PartialRecord(PartialRecord::closed([
                ("x".into(), AttrState::Present),
                ("y".into(), AttrState::Unknown),
            ]))
        );
    }

    #[test]
    fn closed_consistency_rejects_unlisted_attr() {
        let concrete =
            BTreeMap::from_iter([("a".into(), Value::from(1)), ("b".into(), Value::from(2))]);
        let entries = [("a".into(), AttrState::Value(Value::from(1)))];
        assert!(PartialRecord::from_iter(entries.clone()).check_consistency(&concrete));
        assert!(!PartialRecord::closed(entries).check_consistency(&concrete));
    }
}
