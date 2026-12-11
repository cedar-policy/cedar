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

//! This module contains the partial request.

use std::{collections::BTreeMap, sync::Arc};

use smol_str::SmolStr;

use crate::ast::EntityUIDEntry;
use crate::entities::conformance::err::InvalidEnumEntityError;
use crate::entities::SchemaType;
use crate::tpe::entities::typecheck_partial_record;
use crate::tpe::err::{
    InconsistentActionError, InconsistentPrincipalEidError, InconsistentPrincipalTypeError,
    InconsistentResourceEidError, InconsistentResourceTypeError, InvalidPartialContextError,
    NoMatchingReqEnvError, PartialRequestValidationError, RequestConsistencyError,
};
use crate::tpe::value::PartialRecord;
use crate::validator::request_validation_errors::{
    InvalidContextError, UndeclaredPrincipalTypeError, UndeclaredResourceTypeError,
};
use crate::validator::{
    types::{RequestEnv, Type},
    CoreSchema, RequestValidationError, ValidationMode, ValidatorEntityTypeKind, ValidatorSchema,
};
use crate::{
    ast::{Context, Eid, EntityType, EntityUID, Request, Value},
    entities::conformance::is_valid_enumerated_entity,
    extensions::Extensions,
};

/// Partial EntityUID
#[derive(Debug, Clone)]
pub struct PartialEntityUID {
    /// Typename of the entity
    pub ty: EntityType,
    /// Optional EID of the entity
    pub eid: Option<Eid>,
}

#[derive(Debug)]
enum PartialEUIDConsistencyError {
    Unknown,
    InconsistentType(EntityType, EntityType),
    InconsistentEid(Eid, Eid),
}

impl PartialEUIDConsistencyError {
    pub fn into_resource_error(self) -> RequestConsistencyError {
        match self {
            PartialEUIDConsistencyError::Unknown => RequestConsistencyError::UnknownResource,
            PartialEUIDConsistencyError::InconsistentType(partial, concrete) => {
                InconsistentResourceTypeError { partial, concrete }.into()
            }
            PartialEUIDConsistencyError::InconsistentEid(partial, concrete) => {
                InconsistentResourceEidError { partial, concrete }.into()
            }
        }
    }

    pub fn into_principal_error(self) -> RequestConsistencyError {
        match self {
            PartialEUIDConsistencyError::Unknown => RequestConsistencyError::UnknownPrincipal,
            PartialEUIDConsistencyError::InconsistentType(partial, concrete) => {
                InconsistentPrincipalTypeError { partial, concrete }.into()
            }
            PartialEUIDConsistencyError::InconsistentEid(partial, concrete) => {
                InconsistentPrincipalEidError { partial, concrete }.into()
            }
        }
    }
}

#[derive(Debug)]
enum PartialEUIDValidationError {
    UndeclaredType(EntityType),
    InvalidEnum(InvalidEnumEntityError),
}

impl PartialEUIDValidationError {
    pub fn into_resource_error(self) -> RequestValidationError {
        match self {
            PartialEUIDValidationError::UndeclaredType(resource_ty) => {
                UndeclaredResourceTypeError { resource_ty }.into()
            }
            PartialEUIDValidationError::InvalidEnum(enum_err) => enum_err.into(),
        }
    }

    pub fn into_principal_error(self) -> RequestValidationError {
        match self {
            PartialEUIDValidationError::UndeclaredType(principal_ty) => {
                UndeclaredPrincipalTypeError { principal_ty }.into()
            }
            PartialEUIDValidationError::InvalidEnum(enum_err) => enum_err.into(),
        }
    }
}

impl PartialEntityUID {
    fn check_type(
        &self,
        schema: &ValidatorSchema,
        uid: Option<&EntityUID>,
    ) -> Result<(), PartialEUIDValidationError> {
        // Entity type must be declared
        let entity_ty = schema
            .get_entity_type(&self.ty)
            .ok_or_else(|| PartialEUIDValidationError::UndeclaredType(self.ty.clone()))?;
        // If we have a concrete uid and this is an enum entity, it must be one
        // of the choices
        if let (ValidatorEntityTypeKind::Enum(choices), Some(uid)) = (&entity_ty.kind, uid) {
            is_valid_enumerated_entity(choices, uid)
                .map_err(PartialEUIDValidationError::InvalidEnum)?;
        }
        Ok(())
    }

    fn validate(&self, schema: &ValidatorSchema) -> Result<(), PartialEUIDValidationError> {
        self.check_type(schema, EntityUID::try_from(self.clone()).ok().as_ref())
    }

    fn check_consistency(&self, entry: &EntityUIDEntry) -> Result<(), PartialEUIDConsistencyError> {
        let EntityUIDEntry::Known { euid, .. } = entry else {
            return Err(PartialEUIDConsistencyError::Unknown);
        };
        if euid.entity_type() != &self.ty {
            return Err(PartialEUIDConsistencyError::InconsistentType(
                self.ty.clone(),
                euid.entity_type().clone(),
            ));
        }
        if let Some(eid) = &self.eid {
            if eid != euid.eid() {
                return Err(PartialEUIDConsistencyError::InconsistentEid(
                    eid.clone(),
                    euid.eid().clone(),
                ));
            }
        }
        Ok(())
    }
}

impl TryFrom<PartialEntityUID> for EntityUID {
    type Error = ();
    fn try_from(value: PartialEntityUID) -> Result<EntityUID, ()> {
        if let Some(eid) = value.eid {
            Ok(EntityUID::from_components(value.ty, eid, None))
        } else {
            Err(())
        }
    }
}

impl From<EntityUID> for PartialEntityUID {
    fn from(value: EntityUID) -> Self {
        let (ty, eid) = value.components();
        Self { ty, eid: Some(eid) }
    }
}

/// Represents the request tuple <P, A, R, C> (see the Cedar design doc).
#[derive(Debug, Clone)]
pub struct PartialRequest {
    /// Principal associated with the request
    principal: PartialEntityUID,

    /// Action associated with the request
    action: EntityUID,

    /// Resource associated with the request
    resource: PartialEntityUID,

    /// Context associated with the request.
    /// `None` means the entire context is unknown and will result in a residual.
    /// `Some(record)` allows per-field partial information.
    context: Option<PartialRecord>,
}

impl PartialRequest {
    /// Create a well-formed `PartialRequest` (i.e., it conforms to the schema)
    pub fn new(
        principal: PartialEntityUID,
        action: EntityUID,
        resource: PartialEntityUID,
        context: Option<PartialRecord>,
        schema: &ValidatorSchema,
    ) -> Result<Self, PartialRequestValidationError> {
        let mut req = Self {
            principal,
            action,
            resource,
            context,
        };
        req.validate(schema)?;
        // The context is valid, so close it against its declared type.
        if let (Some(ctx), Some(Type::Record { attrs, .. })) =
            (&req.context, schema.context_type(&req.action))
        {
            req.context = Some(ctx.close(attrs));
        }
        Ok(req)
    }

    /// Create a well-formed `PartialRequest` with a concrete `context`, or an unknown one if
    /// `None`, reporting an invalid context as the concrete request validator would
    pub fn new_with_concrete_context(
        principal: PartialEntityUID,
        action: EntityUID,
        resource: PartialEntityUID,
        context: Option<Arc<BTreeMap<SmolStr, Value>>>,
        schema: &ValidatorSchema,
    ) -> Result<Self, RequestValidationError> {
        let partial = context
            .as_ref()
            .map(|c| PartialRecord::concrete_context_for_action(c, &action, schema));
        Self::new(principal, action, resource, partial, schema).map_err(|e| match e {
            PartialRequestValidationError::Concrete(e) => e,
            PartialRequestValidationError::InvalidContext(e) => InvalidContextError {
                context: Context::Value(context.unwrap_or_default()),
                action: Arc::new(e.action),
            }
            .into(),
        })
    }

    // Find the matching `RequestEnv`
    pub(crate) fn find_request_env<'s>(
        &self,
        schema: &'s ValidatorSchema,
    ) -> Result<RequestEnv<'s>, NoMatchingReqEnvError> {
        #[expect(
            clippy::unwrap_used,
            reason = "strict validation should produce concrete action entity uid"
        )]
        schema
            .unlinked_request_envs(ValidationMode::Strict)
            .find(|env| {
                env.action_entity_uid().unwrap() == &self.action
                    && env.principal_entity_type() == Some(&self.principal.ty)
                    && env.resource_entity_type() == Some(&self.resource.ty)
            })
            .ok_or(NoMatchingReqEnvError)
    }

    // Validate `self` with `schema`
    pub(crate) fn validate(
        &self,
        schema: &ValidatorSchema,
    ) -> Result<(), PartialRequestValidationError> {
        // Rejects an external action (RFC 116) as well as an undeclared one.
        let action_id = schema.get_defined_action_id(&self.action)?;
        action_id
            .check_principal_type(&self.principal.ty, &self.action.clone().into())
            .map_err(RequestValidationError::from)?;
        action_id
            .check_resource_type(&self.resource.ty, &self.action.clone().into())
            .map_err(RequestValidationError::from)?;
        self.principal
            .validate(schema)
            .map_err(|e| e.into_principal_error())?;
        self.resource
            .validate(schema)
            .map_err(|e| e.into_resource_error())?;
        // A defined action always has a context type.
        if let (Some(context), Some(ty)) = (&self.context, action_id.context_type()) {
            self.validate_context(context, ty, schema)?;
        }
        Ok(())
    }

    /// Validate a partial context against the action's declared context type.
    fn validate_context(
        &self,
        context: &PartialRecord,
        expected_ty: &Type,
        schema: &ValidatorSchema,
    ) -> Result<(), PartialRequestValidationError> {
        #[expect(
            clippy::expect_used,
            reason = "a context type declared in the schema always has a `SchemaType`"
        )]
        let schema_ty = SchemaType::try_from(expected_ty.clone())
            .expect("a context type declared in the schema always has a `SchemaType`");
        typecheck_partial_record(context, &schema_ty, Extensions::all_available()).map_err(
            |err| InvalidPartialContextError {
                action: self.action.clone(),
                err,
            },
        )?;

        // Validate entity UIDs in the known parts of the context
        context
            .validate_euids(&CoreSchema::new(schema))
            .map_err(RequestValidationError::from)?;
        Ok(())
    }

    /// Check consistency between a [`PartialRequest`] and a [`Request`]
    pub fn check_consistency(&self, request: &Request) -> Result<(), RequestConsistencyError> {
        self.principal
            .check_consistency(&request.principal)
            .map_err(|e| e.into_principal_error())?;
        self.resource
            .check_consistency(&request.resource)
            .map_err(|e| e.into_resource_error())?;

        match &request.action {
            EntityUIDEntry::Unknown { .. } => {
                return Err(RequestConsistencyError::UnknownAction);
            }
            EntityUIDEntry::Known { euid, .. } => {
                if euid.as_ref() != &self.action {
                    return Err(InconsistentActionError {
                        partial: self.action.clone(),
                        concrete: euid.as_ref().clone(),
                    }
                    .into());
                }
            }
        }

        match &request.context {
            Some(Context::Value(c)) => {
                if let Some(ctx) = &self.context {
                    if !ctx.check_consistency(c.as_ref()) {
                        return Err(RequestConsistencyError::InconsistentContext);
                    }
                }
            }
            Some(Context::RestrictedResidual { .. }) => {
                return Err(RequestConsistencyError::ConcreteContextContainsUnknowns);
            }
            None => {
                return Err(RequestConsistencyError::UnknownContext);
            }
        }
        Ok(())
    }

    /// Get the [`EntityType`] of `principal`
    pub fn principal_type(&self) -> &EntityType {
        &self.principal.ty
    }

    /// Get the [`EntityType`] of `resource`
    pub fn resource_type(&self) -> &EntityType {
        &self.resource.ty
    }

    /// Get the `principal`
    pub fn principal(&self) -> &PartialEntityUID {
        &self.principal
    }

    /// Get the `resource`
    pub fn resource(&self) -> &PartialEntityUID {
        &self.resource
    }

    /// Get the `action`
    pub fn action(&self) -> &EntityUID {
        &self.action
    }

    /// Get the `context`
    pub fn context(&self) -> Option<&PartialRecord> {
        self.context.as_ref()
    }
}

#[cfg(test)]
mod invalid_requests {
    use std::{collections::BTreeMap, sync::Arc};

    use crate::{
        ast::{EntityUID, Value},
        extensions::Extensions,
        test_utils::{expect_err, ExpectedErrorMessage, ExpectedErrorMessageBuilder},
        tpe::{request::PartialRequest, test_utils::parse_partial_euid, value::PartialRecord},
        validator::ValidatorSchema,
    };

    #[track_caller]
    fn schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            r#"
        entity A enum ["foo"];
        entity B;
        entity C;
        external action ext;
        action a appliesTo {
          principal: A,
          resource: B,
          context: {
            "" : A,
          }
        };
        action b appliesTo {
          principal: B,
          resource: A,
        };
        "#,
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    #[track_caller]
    fn expect_validation_err(
        principal: &str,
        action: &str,
        resource: &str,
        context: Option<Arc<BTreeMap<smol_str::SmolStr, Value>>>,
        msg: &ExpectedErrorMessage<'_>,
    ) {
        let action: EntityUID = action.parse().unwrap();
        let schema = schema();
        let err = PartialRequest::new(
            parse_partial_euid(principal),
            action.clone(),
            parse_partial_euid(resource),
            context
                .map(|c| PartialRecord::concrete_context_for_action(c.as_ref(), &action, &schema)),
            &schema,
        )
        .expect_err("should fail to validate");
        expect_err("", &miette::Report::new(err), msg);
    }

    #[test]
    fn unknown_action() {
        expect_validation_err(
            "A",
            r#"Action::"c""#,
            "B",
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"request's action `Action::"c"` is not declared in the schema"#,
            )
            .exactly_one_underline(r#"Action::"c""#)
            .build(),
        );
    }

    /// An external action yields no request environment, so no partial
    /// request is valid for it either.
    #[test]
    fn external_action() {
        expect_validation_err(
            "A",
            r#"Action::"ext""#,
            "B",
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"request's action `Action::"ext"` is declared `external` in the schema"#,
            )
            .help("an `external` action does not declare what it applies to, so no request can be valid for it")
            .exactly_one_underline(r#"Action::"ext""#)
            .build(),
        );
    }

    #[test]
    fn unknown_principal() {
        expect_validation_err(
            "D",
            r#"Action::"a""#,
            "B",
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"principal type `D` is not valid for `Action::"a"`"#,
            )
            .help(r#"valid principal types for `Action::"a"`: `A`"#)
            .exactly_one_underline("D")
            .build(),
        );
    }

    #[test]
    fn unknown_resource() {
        expect_validation_err(
            "A",
            r#"Action::"a""#,
            "D",
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"resource type `D` is not valid for `Action::"a"`"#,
            )
            .help(r#"valid resource types for `Action::"a"`: `B`"#)
            .exactly_one_underline("D")
            .build(),
        );
    }

    #[test]
    fn invalid_principal_for_action() {
        expect_validation_err(
            "C",
            r#"Action::"a""#,
            "B",
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"principal type `C` is not valid for `Action::"a"`"#,
            )
            .help(r#"valid principal types for `Action::"a"`: `A`"#)
            .exactly_one_underline("C")
            .build(),
        );
    }

    #[test]
    fn invalid_resource_for_action() {
        expect_validation_err(
            "A",
            r#"Action::"a""#,
            "C",
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"resource type `C` is not valid for `Action::"a"`"#,
            )
            .help(r#"valid resource types for `Action::"a"`: `B`"#)
            .exactly_one_underline("C")
            .build(),
        );
    }

    #[test]
    fn invalid_principal_enum() {
        expect_validation_err(
            r#"A::"bar""#,
            r#"Action::"a""#,
            "B",
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"entity `A::"bar"` is of an enumerated entity type, but `"bar"` is not declared as a valid eid"#,
            )
            .help(r#"valid entity eids: "foo""#)
            .build(),
        );
    }

    #[test]
    fn invalid_resource_enum() {
        expect_validation_err(
            "B",
            r#"Action::"b""#,
            r#"A::"bar""#,
            None,
            &ExpectedErrorMessageBuilder::error(
                r#"entity `A::"bar"` is of an enumerated entity type, but `"bar"` is not declared as a valid eid"#,
            )
            .help(r#"valid entity eids: "foo""#)
            .build(),
        );
    }

    #[test]
    fn invalid_context() {
        // action `a` requires a context attribute `""` of type `A`, but we
        // supply a `Long`
        expect_validation_err(
            "A",
            r#"Action::"a""#,
            "B",
            Some(Arc::new(BTreeMap::from_iter([("".into(), 1.into())]))),
            &ExpectedErrorMessageBuilder::error(
                r#"context is not valid for `Action::"a"`: type mismatch: value was expected to have type `A`, but it actually has type long: `1`"#,
            )
            .build(),
        );
    }

    #[test]
    fn invalid_partial_context() {
        let action: EntityUID = r#"Action::"a""#.parse().unwrap();
        let err = PartialRequest::new(
            parse_partial_euid("A"),
            action,
            parse_partial_euid("B"),
            Some(PartialRecord::from_iter([(
                "bogus".into(),
                crate::tpe::value::AttrState::Absent,
            )])),
            &schema(),
        )
        .expect_err("should fail to validate");
        expect_err(
            "",
            &miette::Report::new(err),
            &ExpectedErrorMessageBuilder::error(
                r#"context is not valid for `Action::"a"`: type mismatch: partial record was expected to have type { "" => (required) `A` }, but it states the undeclared attribute `bogus`"#,
            )
            .build(),
        );
    }
}

#[cfg(test)]
mod inconsistent_requests {
    use std::{collections::BTreeMap, sync::Arc};

    use crate::{
        ast::{Context, EntityUIDEntry, Request, Value},
        extensions::Extensions,
        test_utils::{expect_err, ExpectedErrorMessageBuilder},
        tpe::{request::PartialRequest, test_utils::parse_partial_euid},
        validator::ValidatorSchema,
    };

    #[track_caller]
    fn schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            r#"
        entity A;
        entity B;
        action a appliesTo {
          principal: A,
          resource: B,
          context: {
            "foo" : Long,
          }
        };
        action b appliesTo {
          principal: A,
          resource: B,
        };
        "#,
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    /// A `PartialRequest` with a concrete principal `A::"p"`, action `a`,
    /// concrete resource `B::"r"`, and context `{foo: 0}`.
    #[track_caller]
    fn request() -> PartialRequest {
        let Ok(Context::Value(context)) = Context::from_json_value(serde_json::json!({ "foo": 0 }))
        else {
            panic!("expected concrete context")
        };
        let schema = schema();
        PartialRequest::new_with_concrete_context(
            parse_partial_euid(r#"A::"p""#),
            r#"Action::"a""#.parse().unwrap(),
            parse_partial_euid(r#"B::"r""#),
            Some(context),
            &schema,
        )
        .unwrap()
    }

    /// Build a concrete [`Request`] out of the given components.
    #[track_caller]
    fn concrete_request(
        principal: &str,
        action: &str,
        resource: &str,
        context: BTreeMap<smol_str::SmolStr, Value>,
    ) -> Request {
        Request::new_unchecked(
            EntityUIDEntry::known(principal.parse().unwrap(), None),
            EntityUIDEntry::known(action.parse().unwrap(), None),
            EntityUIDEntry::known(resource.parse().unwrap(), None),
            Some(Context::Value(Arc::new(context))),
        )
    }

    #[track_caller]
    fn ctx() -> BTreeMap<smol_str::SmolStr, Value> {
        BTreeMap::from_iter([("foo".into(), 0.into())])
    }

    /// Check that [`request()`] is inconsistent with `concrete`, expecting the
    /// given error message.
    #[track_caller]
    fn expect_inconsistency(concrete: &Request, error: &str) {
        let err = request()
            .check_consistency(concrete)
            .expect_err("should be inconsistent");
        expect_err(
            "",
            &miette::Report::new(err),
            &ExpectedErrorMessageBuilder::error(error).build(),
        );
    }

    #[test]
    fn unknown_principal() {
        let concrete = Request::new_unchecked(
            EntityUIDEntry::unknown(),
            EntityUIDEntry::known(r#"Action::"a""#.parse().unwrap(), None),
            EntityUIDEntry::known(r#"B::"r""#.parse().unwrap(), None),
            Some(Context::Value(Arc::new(ctx()))),
        );
        expect_inconsistency(&concrete, "the concrete request's principal is unknown");
    }

    #[test]
    fn unknown_resource() {
        let concrete = Request::new_unchecked(
            EntityUIDEntry::known(r#"A::"p""#.parse().unwrap(), None),
            EntityUIDEntry::known(r#"Action::"a""#.parse().unwrap(), None),
            EntityUIDEntry::unknown(),
            Some(Context::Value(Arc::new(ctx()))),
        );
        expect_inconsistency(&concrete, "the concrete request's resource is unknown");
    }

    #[test]
    fn unknown_action() {
        let concrete = Request::new_unchecked(
            EntityUIDEntry::known(r#"A::"p""#.parse().unwrap(), None),
            EntityUIDEntry::unknown(),
            EntityUIDEntry::known(r#"B::"r""#.parse().unwrap(), None),
            Some(Context::Value(Arc::new(ctx()))),
        );
        expect_inconsistency(&concrete, "the concrete request's action is unknown");
    }

    #[test]
    fn unknown_context() {
        let concrete = Request::new_unchecked(
            EntityUIDEntry::known(r#"A::"p""#.parse().unwrap(), None),
            EntityUIDEntry::known(r#"Action::"a""#.parse().unwrap(), None),
            EntityUIDEntry::known(r#"B::"r""#.parse().unwrap(), None),
            None,
        );
        expect_inconsistency(&concrete, "the concrete request's context is unknown");
    }

    #[test]
    fn principal_type() {
        let concrete = concrete_request(r#"B::"p""#, r#"Action::"a""#, r#"B::"r""#, ctx());
        expect_inconsistency(
            &concrete,
            "partial request principal type `A` does not match concrete request principal type `B`",
        );
    }

    #[test]
    fn principal_id() {
        let concrete = concrete_request(r#"A::"other""#, r#"Action::"a""#, r#"B::"r""#, ctx());
        expect_inconsistency(
            &concrete,
            "partial request principal id `p` does not match concrete request principal id `other`",
        );
    }

    #[test]
    fn action_type() {
        let concrete = concrete_request(r#"A::"p""#, r#"Foo::"a""#, r#"B::"r""#, ctx());
        expect_inconsistency(
            &concrete,
            r#"partial request action `Action::"a"` does not match concrete request action `Foo::"a"`"#,
        );
    }

    #[test]
    fn action_id() {
        let concrete = concrete_request(r#"A::"p""#, r#"Action::"b""#, r#"B::"r""#, ctx());
        expect_inconsistency(
            &concrete,
            r#"partial request action `Action::"a"` does not match concrete request action `Action::"b"`"#,
        );
    }

    #[test]
    fn resource_type() {
        let concrete = concrete_request(r#"A::"p""#, r#"Action::"a""#, r#"A::"r""#, ctx());
        expect_inconsistency(
            &concrete,
            "partial request resource type `B` does not match concrete request resource type `A`",
        );
    }

    #[test]
    fn resource_id() {
        let concrete = concrete_request(r#"A::"p""#, r#"Action::"a""#, r#"B::"other""#, ctx());
        expect_inconsistency(
            &concrete,
            "partial request resource id `r` does not match concrete request resource id `other`",
        );
    }

    #[test]
    fn context() {
        let concrete = concrete_request(
            r#"A::"p""#,
            r#"Action::"a""#,
            r#"B::"r""#,
            BTreeMap::from_iter([("foo".into(), 1.into())]),
        );
        expect_inconsistency(
            &concrete,
            "the partial and concrete request contexts do not match",
        );
    }

    #[test]
    fn concrete_context_contains_unknowns() {
        use crate::ast::{Expr, Unknown};
        let residual =
            BTreeMap::from_iter([("foo".into(), Expr::unknown(Unknown::new_untyped("foo")))]);
        let concrete = Request::new_unchecked(
            EntityUIDEntry::known(r#"A::"p""#.parse().unwrap(), None),
            EntityUIDEntry::known(r#"Action::"a""#.parse().unwrap(), None),
            EntityUIDEntry::known(r#"B::"r""#.parse().unwrap(), None),
            Some(Context::RestrictedResidual(Arc::new(residual))),
        );
        expect_inconsistency(
            &concrete,
            "the concrete request's context contains unknowns",
        );
    }
}

#[cfg(test)]
mod partial_context_euids {
    use crate::ast::EntityUID;
    use crate::ast::Value;
    use crate::extensions::Extensions;
    use crate::tpe::err::{
        InvalidPartialContextError, PartialRequestValidationError, PartialTypecheckError,
    };
    use crate::tpe::request::PartialRequest;
    use crate::tpe::test_utils::parse_partial_euid;
    use crate::tpe::value::{AttrState, PartialRecord};
    use crate::validator::{RequestValidationError, ValidatorSchema};
    use cool_asserts::assert_matches;
    use insta::assert_snapshot;
    use rstest::rstest;

    fn schema() -> ValidatorSchema {
        ValidatorSchema::from_cedarschema_str(
            r#"
            entity Color enum ["red", "blue"];
            entity User;
            entity Doc;
            action Read appliesTo { principal: User, resource: Doc,
                                    context: { c: Color, nested: { c: Color } } };
            "#,
            Extensions::all_available(),
        )
        .unwrap()
        .0
    }

    fn bad_color() -> AttrState {
        let euid: EntityUID = r#"Color::"green""#.parse().unwrap();
        AttrState::Value(Value::from(euid))
    }

    fn validate(context: PartialRecord) -> Result<(), PartialRequestValidationError> {
        let action: EntityUID = r#"Action::"Read""#.parse().unwrap();
        PartialRequest::new(
            parse_partial_euid(r#"User::"a""#),
            action,
            parse_partial_euid(r#"Doc::"d""#),
            Some(context),
            &schema(),
        )
        .map(|_| ())
    }

    /// Euids are validated wherever they are known, including under a record
    /// whose sibling fields are unknown — an unknown field elsewhere must not
    /// stop the rest of the context being checked.
    #[rstest]
    #[case::top_level(PartialRecord::from_iter([
        ("c".into(), bad_color()),
        ("nested".into(), AttrState::Present),
    ]))]
    #[case::nested(PartialRecord::from_iter([
        ("c".into(), AttrState::Present),
        (
            "nested".into(),
            AttrState::PartialRecord(PartialRecord::from_iter([("c".into(), bad_color())])),
        ),
    ]))]
    fn invalid_enum_eid_is_rejected(#[case] context: PartialRecord) {
        assert_matches!(
            validate(context),
            Err(PartialRequestValidationError::Concrete(
                RequestValidationError::InvalidEnumEntity(_)
            ))
        );
    }

    /// A type error under a record that isn't fully concrete must be reported,
    /// not panicked on: the concrete error needs a `RestrictedExpr`, which a
    /// partial value can't be losslessly rendered as.
    #[test]
    fn type_error_in_non_concrete_record_is_reported() {
        let err = |context| {
            assert_matches!(
                validate(context),
                Err(PartialRequestValidationError::InvalidContext(InvalidPartialContextError {
                    err: PartialTypecheckError::PartialRecord(e),
                    ..
                })) => e.to_string()
            )
        };
        // Undeclared attr nested under a record, with an unknown sibling so the
        // record cannot be rendered concretely.
        let inner = PartialRecord::from_iter([
            ("c".into(), AttrState::Present),
            ("bogus".into(), AttrState::Value(Value::from(1))),
        ]);
        let context = PartialRecord::from_iter([
            ("c".into(), AttrState::Present),
            ("nested".into(), AttrState::PartialRecord(inner)),
        ]);
        assert_snapshot!(
            err(context),
            @r#"type mismatch: partial record was expected to have type { "c" => (required) `Color` }, but it states the undeclared attribute `bogus`"#
        );

        let rec = PartialRecord::from_iter([("x".into(), AttrState::Value(Value::from(1)))]);
        let context = PartialRecord::from_iter([
            ("c".into(), AttrState::PartialRecord(rec)),
            ("nested".into(), AttrState::Present),
        ]);
        assert_snapshot!(
            err(context),
            @"type mismatch: partial record was expected to have type `Color`, but that type is not a record type"
        );
    }
}
