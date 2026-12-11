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

use cedar_policy_core::ast;
use cedar_policy_core::authorizer::Decision;
use cedar_policy_core::batched_evaluator::is_authorized_batched;
use cedar_policy_core::batched_evaluator::{
    err::BatchedEvalError, EntityLoader as EntityLoaderInternal,
};
use cedar_policy_core::evaluator::RestrictedEvaluator;
use cedar_policy_core::extensions::Extensions;
use cedar_policy_core::tpe;
use cedar_policy_core::tpe::value::AttrState;
use itertools::Itertools;
use ref_cast::RefCast;
use smol_str::SmolStr;

use crate::{
    api, tpe_err, Authorizer, Context, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    EvaluationError, PartialEntityError, PartialRequestCreationError, PermissionQueryError, Policy,
    PolicyId, PolicySet, Request, RequestValidationError, RestrictedExpression, Schema,
    TpeReauthorizationError,
};

/// A partial [`EntityUid`].
/// That is, its [`EntityId`] could be unknown
#[doc = include_str!("../../experimental_warning.md")]
#[repr(transparent)]
#[derive(Debug, Clone, RefCast)]
pub struct PartialEntityUid(pub(crate) tpe::request::PartialEntityUID);

#[doc(hidden)]
impl AsRef<tpe::request::PartialEntityUID> for PartialEntityUid {
    fn as_ref(&self) -> &tpe::request::PartialEntityUID {
        &self.0
    }
}

impl PartialEntityUid {
    /// Construct a [`PartialEntityUid`]
    pub fn new(ty: EntityTypeName, id: Option<EntityId>) -> Self {
        Self(tpe::request::PartialEntityUID {
            ty: ty.0,
            eid: id.map(|id| <EntityId as AsRef<ast::Eid>>::as_ref(&id).clone()),
        })
    }

    /// Construct a [`PartialEntityUid`] from a concrete [`EntityUid`].
    pub fn from_concrete(euid: EntityUid) -> Self {
        let (ty, eid) = euid.0.components();
        Self(tpe::request::PartialEntityUID { ty, eid: Some(eid) })
    }
}

/// A partial [`Request`]
///
/// Its principal/resource types and action must be known. Its principal and resource ids, and
/// any part of its context, may be unknown.
#[doc = include_str!("../../experimental_warning.md")]
#[repr(transparent)]
#[derive(Debug, Clone, RefCast)]
pub struct PartialRequest(pub(crate) tpe::request::PartialRequest);

#[doc(hidden)]
impl AsRef<tpe::request::PartialRequest> for PartialRequest {
    fn as_ref(&self) -> &tpe::request::PartialRequest {
        &self.0
    }
}

/// Partial information about a request's context.
#[doc = include_str!("../../experimental_warning.md")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialContext(cedar_policy_core::tpe::value::PartialRecord);

impl PartialContext {
    /// A context about which nothing is known
    pub fn unknown() -> Self {
        Self(cedar_policy_core::tpe::value::PartialRecord::unknown())
    }

    /// A fully known context.
    pub fn from_concrete(
        context: &Context,
        action: &EntityUid,
        schema: &Schema,
    ) -> Result<Self, PartialRequestCreationError> {
        match &context.0 {
            ast::Context::RestrictedResidual(_) => {
                Err(PartialRequestCreationError::ContextContainsUnknowns)
            }
            ast::Context::Value(concrete) => Ok(Self(
                cedar_policy_core::tpe::value::PartialRecord::concrete_context_for_action(
                    concrete,
                    action.as_ref(),
                    schema.as_ref(),
                ),
            )),
        }
    }

    /// Construct a context for a partial record
    ///
    /// Validated against the action's context type by [`PartialRequest::new`].
    pub fn from_partial_record(record: PartialRecord) -> Result<Self, EvaluationError> {
        Ok(Self(record.into_internal()?))
    }

    /// Parse a partial context from JSON
    pub fn from_json_value(
        context: serde_json::Value,
        action: &EntityUid,
        schema: &Schema,
    ) -> Result<Self, tpe_err::JsonDeserializationError> {
        tpe::entities::json::parse_context_json(context, action.as_ref(), schema.as_ref()).map(Self)
    }

    /// Serialize to the JSON that [`PartialContext::from_json_value`] reads for `action`. An
    /// unknown context is written as `{}`.
    pub fn to_json_value(
        &self,
        action: &EntityUid,
        schema: &Schema,
    ) -> Result<serde_json::Value, tpe_err::EntitiesError> {
        tpe::entities::json::context_to_json(&self.0, action.as_ref(), schema.as_ref())
    }
}

impl PartialRequest {
    /// Construct a valid [`PartialRequest`] according to a [`Schema`]
    pub fn new(
        principal: PartialEntityUid,
        action: EntityUid,
        resource: PartialEntityUid,
        context: PartialContext,
        schema: &Schema,
    ) -> Result<Self, PartialRequestCreationError> {
        tpe::request::PartialRequest::new(principal.0, action.0, resource.0, context.0, &schema.0)
            .map(Self)
            .map_err(PartialRequestCreationError::from)
    }
}

/// Like [`PartialRequest`] but only `resource` can be unknown
///
/// Intended for use with [`PolicySet::query_resource`].
#[doc = include_str!("../../experimental_warning.md")]
#[derive(Debug, Clone)]
pub struct ResourceQueryRequest {
    request: PartialRequest,
    /// Concrete context, returned by `to_request`.
    context: Context,
}

impl ResourceQueryRequest {
    /// Construct a valid [`ResourceQueryRequest`] according to a [`Schema`]
    pub fn new(
        principal: EntityUid,
        action: EntityUid,
        resource: EntityTypeName,
        context: Context,
        schema: &Schema,
    ) -> Result<Self, PartialRequestCreationError> {
        let partial_context = PartialContext::from_concrete(&context, &action, schema)?;
        PartialRequest::new(
            PartialEntityUid(principal.0.into()),
            action,
            PartialEntityUid::new(resource, None),
            partial_context,
            schema,
        )
        .map(|request| Self { request, context })
    }

    fn principal(&self) -> EntityUid {
        #[expect(
            clippy::unwrap_used,
            reason = "constructor requires concrete principal"
        )]
        EntityUid(self.request.0.principal().clone().try_into().unwrap())
    }

    /// Convert this to a [`Request`] by providing the resource [`EntityId`]
    ///
    /// Even though the partial request was already validated in [`ResourceQueryRequest::new`],
    /// to ensure that the concrete request returned here is valid we still need to
    /// check the resource entity id. If the resource has an enum entity type,
    /// then its id must be one of the listed instances of that type.
    pub fn to_request(
        &self,
        resource_id: EntityId,
        schema: Option<&Schema>,
    ) -> Result<Request, RequestValidationError> {
        Request::new(
            self.principal(),
            EntityUid(self.request.0.action().clone()),
            EntityUid::from_type_name_and_id(
                EntityTypeName(self.request.0.resource_type().clone()),
                resource_id,
            ),
            self.context.clone(),
            schema,
        )
    }
}

/// Like [`PartialRequest`] but only `principal` can be unknown
///
/// Intended for use with [`PolicySet::query_principal`].
#[doc = include_str!("../../experimental_warning.md")]
#[derive(Debug, Clone)]
pub struct PrincipalQueryRequest {
    request: PartialRequest,
    /// Concrete context, returned by `to_request`.
    context: Context,
}

impl PrincipalQueryRequest {
    /// Construct a valid [`PrincipalQueryRequest`] according to a [`Schema`]
    pub fn new(
        principal: EntityTypeName,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
        schema: &Schema,
    ) -> Result<Self, PartialRequestCreationError> {
        let partial_context = PartialContext::from_concrete(&context, &action, schema)?;
        PartialRequest::new(
            PartialEntityUid::new(principal, None),
            action,
            PartialEntityUid(resource.0.into()),
            partial_context,
            schema,
        )
        .map(|request| Self { request, context })
    }

    fn resource(&self) -> EntityUid {
        #[expect(clippy::unwrap_used, reason = "constructor requires concrete resource")]
        EntityUid(self.request.0.resource().clone().try_into().unwrap())
    }

    /// Convert this to a [`Request`] by providing the principal [`EntityId`]
    ///
    /// Even though the partial request was already validated in [`PrincipalQueryRequest::new`],
    /// to ensure that the concrete request returned here is valid we still need to
    /// check the principal entity id. If the principal has an enum entity type,
    /// then its id must be one of the listed instances of that type.
    pub fn to_request(
        &self,
        principal_id: EntityId,
        schema: Option<&Schema>,
    ) -> Result<Request, RequestValidationError> {
        Request::new(
            EntityUid::from_type_name_and_id(
                EntityTypeName(self.request.0.principal_type().clone()),
                principal_id,
            ),
            EntityUid(self.request.0.action().clone()),
            self.resource(),
            self.context.clone(),
            schema,
        )
    }
}

/// Defines a [`PartialRequest`] which additionally leaves the action
/// undefined, enabling queries listing what actions might be authorized.
///
/// See [`PolicySet::query_action`] for documentation and example usage.
#[doc = include_str!("../../experimental_warning.md")]
#[derive(Debug, Clone)]
pub struct ActionQueryRequest {
    principal: PartialEntityUid,
    resource: PartialEntityUid,
    context: Option<Context>,
    schema: Schema,
}

impl ActionQueryRequest {
    /// Construct an [`ActionQueryRequest`].
    ///
    /// Unlike [`PartialRequest::new`], this constructor cannot validate the
    /// request because request validation requires knowing the specific action
    /// being authorized. Further, [`PolicySet::query_action`] cannot report
    /// request validation errors because it is expected that the
    /// `principal`, `resource`, and `context` will be invalid for many of the
    /// actions in the schema.
    pub fn new(
        principal: PartialEntityUid,
        resource: PartialEntityUid,
        context: Option<Context>,
        schema: Schema,
    ) -> Result<Self, PartialRequestCreationError> {
        if matches!(&context, Some(c) if matches!(&c.0, ast::Context::RestrictedResidual(_))) {
            return Err(PartialRequestCreationError::ContextContainsUnknowns);
        }
        Ok(Self {
            principal,
            resource,
            context,
            schema,
        })
    }

    fn partial_request(&self, action: EntityUid) -> Option<PartialRequest> {
        let context = match &self.context {
            Some(context) => PartialContext::from_concrete(context, &action, &self.schema).ok()?,
            None => PartialContext::unknown(),
        };
        PartialRequest::new(
            self.principal.clone(),
            action,
            self.resource.clone(),
            context,
            &self.schema,
        )
        .ok()
    }
}

/// What is known about an attribute or tag of a [`PartialEntity`], or field of a [`PartialContext`].
#[doc = include_str!("../../experimental_warning.md")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartialAttribute {
    /// The attribute exists and has this value.
    Value(RestrictedExpression),
    /// The attribute exists and is a partially known record.
    Record(PartialRecord),
    /// The attribute exists, but its value is unknown.
    Present,
    /// The attribute is known not to exist.
    Absent,
    /// Nothing is known about the attribute.
    Unknown,
}

impl PartialAttribute {
    fn into_internal(self, eval: &RestrictedEvaluator<'_>) -> Result<AttrState, EvaluationError> {
        match self {
            Self::Value(e) => Ok(AttrState::Value(eval.interpret(e.0.as_borrowed())?)),
            Self::Record(r) => r.evaluate(eval).map(AttrState::PartialRecord),
            Self::Present => Ok(AttrState::Present),
            Self::Absent => Ok(AttrState::Absent),
            Self::Unknown => Ok(AttrState::Unknown),
        }
    }
}

impl From<RestrictedExpression> for PartialAttribute {
    fn from(value: RestrictedExpression) -> Self {
        Self::Value(value)
    }
}

/// A record whose attributes are individually known, unknown, or absent.
///
/// An unlisted attribute is filled in from the schema: present if required, unknown if optional.
#[doc = include_str!("../../experimental_warning.md")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialRecord(BTreeMap<SmolStr, PartialAttribute>);

impl PartialRecord {
    /// A record about which nothing is known, so every attribute is unknown until the schema is
    /// applied.
    pub fn unknown() -> Self {
        Self(BTreeMap::new())
    }

    /// Construct a [`PartialRecord`] from attributes
    pub fn new(attrs: impl IntoIterator<Item = (impl Into<String>, PartialAttribute)>) -> Self {
        Self(
            attrs
                .into_iter()
                .map(|(k, v)| (SmolStr::from(k.into()), v))
                .collect(),
        )
    }

    /// The attributes this record states
    pub fn attrs(&self) -> impl Iterator<Item = (&str, &PartialAttribute)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    fn into_internal(
        self,
    ) -> Result<cedar_policy_core::tpe::value::PartialRecord, EvaluationError> {
        self.evaluate(&RestrictedEvaluator::new(Extensions::all_available()))
    }

    fn evaluate(
        self,
        eval: &RestrictedEvaluator<'_>,
    ) -> Result<cedar_policy_core::tpe::value::PartialRecord, EvaluationError> {
        self.0
            .into_iter()
            .map(|(k, v)| Ok((k, v.into_internal(eval)?)))
            .collect()
    }
}

/// Partial [`Entity`]
#[doc = include_str!("../../experimental_warning.md")]
#[repr(transparent)]
#[derive(Debug, Clone, RefCast)]
pub struct PartialEntity(pub(crate) tpe::entities::PartialEntity);

impl PartialEntity {
    /// Construct a [`PartialEntity`]
    ///
    /// `attrs` and `tags` give the known attributes and tags. A declared attribute that `attrs`
    /// does not list is filled in from the schema: present if it is required and unknown if it is
    /// optional. A tag that `tags` does not list is unknown. `ancestors` is `None` if the
    /// ancestors are unknown.
    pub fn new(
        uid: EntityUid,
        attrs: PartialRecord,
        ancestors: Option<HashSet<EntityUid>>,
        tags: PartialRecord,
        schema: &Schema,
    ) -> Result<Self, PartialEntityError> {
        Ok(Self(tpe::entities::PartialEntity::new(
            uid.0,
            attrs.into_internal()?,
            ancestors.map(|s| s.into_iter().map(|e| e.0).collect()),
            tags.into_internal()?,
            &schema.0,
        )?))
    }
}

/// Partial [`Entities`]
#[doc = include_str!("../../experimental_warning.md")]
#[repr(transparent)]
#[derive(Debug, Clone, RefCast)]
pub struct PartialEntities(pub(crate) tpe::entities::PartialEntities);

#[doc(hidden)]
impl AsRef<tpe::entities::PartialEntities> for PartialEntities {
    fn as_ref(&self) -> &tpe::entities::PartialEntities {
        &self.0
    }
}

impl PartialEntities {
    /// Construct [`PartialEntities`] from JSON.
    ///
    /// Accepts the concrete entity format, where any attribute or tag may instead be a `partial`
    /// marker:
    ///
    /// ```json
    /// {
    ///   "uid": { "type": "User", "id": "alice" },
    ///   "attrs": {
    ///     "name": "Alice",
    ///     "nickname": { "__extn": { "fn": "partial", "arg": "absent" } },
    ///     "email": { "__extn": { "fn": "partial", "arg": "present" } },
    ///     "meta": { "a": 1, "b": { "__extn": { "fn": "partial", "arg": "present" } } }
    ///   },
    ///   "parents": [],
    ///   "tags": { "role": { "__extn": { "fn": "partial", "arg": "present" } } }
    /// }
    /// ```
    ///
    /// The `arg` of a marker is `"present"`, `"absent"`, or `"unknown"`. A marker is rejected where
    /// the declared type is a record with an `__extn` attribute, since it would be ambiguous with a
    /// concrete record.
    ///
    /// An omitted attribute is present if required and unknown if optional; an omitted tag is
    /// unknown. Mark either `"absent"` explicitly.
    pub fn from_json_value(
        value: serde_json::Value,
        schema: &Schema,
    ) -> Result<Self, tpe_err::EntitiesError> {
        tpe::entities::PartialEntities::from_json_value(value, &schema.0).map(Self)
    }

    /// Construct [`PartialEntities`] from a string of JSON
    pub fn from_json_str(json: &str, schema: &Schema) -> Result<Self, tpe_err::EntitiesError> {
        tpe::entities::PartialEntities::from_json_str(json, &schema.0).map(Self)
    }

    /// Serialize to the JSON that [`PartialEntities::from_json_value`] reads
    pub fn to_json_value(
        &self,
        schema: &Schema,
    ) -> Result<serde_json::Value, tpe_err::EntitiesError> {
        self.0.to_json_value(&schema.0)
    }

    /// Construct [`PartialEntities`] given a fully concrete [`Entities`]
    pub fn from_concrete(
        entities: Entities,
        schema: &Schema,
    ) -> Result<Self, tpe_err::EntitiesError> {
        tpe::entities::PartialEntities::from_concrete(entities.0, &schema.0).map(Self)
    }

    /// Create a `PartialEntities` with no entities
    pub fn empty() -> Self {
        Self(tpe::entities::PartialEntities::new())
    }

    /// Construct [`PartialEntities`] from an iterator of [`PartialEntity`]
    pub fn from_partial_entities(
        entities: impl IntoIterator<Item = PartialEntity>,
        schema: &Schema,
    ) -> Result<Self, tpe_err::EntitiesError> {
        Ok(Self(tpe::entities::PartialEntities::from_entities(
            entities.into_iter().map(|entity| entity.0),
            &schema.0,
        )?))
    }
}

/// A response to a partial authorization request.
///
/// Most callers will want to first check if a concrete authorization decision was reached using
/// [`TpeResponse::decision`] before inspecting the unevaluated policies with
/// [`TpeResponse::residual_policies`] or resuming evaluation after providing
/// the missing parts of the request with [`TpeResponse::reauthorize`].
#[doc = include_str!("../../experimental_warning.md")]
#[repr(transparent)]
#[derive(Debug, Clone, RefCast)]
pub struct TpeResponse<'a>(pub(crate) tpe::response::Response<'a>);

#[doc(hidden)]
impl<'a> AsRef<tpe::response::Response<'a>> for TpeResponse<'a> {
    fn as_ref(&self) -> &tpe::response::Response<'a> {
        &self.0
    }
}

impl TpeResponse<'_> {
    /// Get the authorization decision, if TPE reached a concrete decision.
    ///
    /// This function can return three possible values:
    /// * `Some(Decision::Allow)`, when there was enough information in the
    ///   partial request to concretely decide that the request should be allowed.
    /// * `Some(Decision::Deny)`, when there was enough information to decide
    ///   that the request should be denied.
    /// * `None`, when the partial request did _not_ provide enough information to reach an
    ///   authorization decision. In this case you can use [`TpeResponse::reauthorize`] to provide
    ///   the missing parts of the request and reach a concrete decision.
    pub fn decision(&self) -> Option<Decision> {
        self.0.decision()
    }

    /// Get the determining policies for the partial authorization decision.
    /// These are a subset of the determining policies in the response returned
    /// after calling [`TpeResponse::reauthorize`] with a concrete request and entities.
    ///
    /// When [`TpeResponse::decision`] returns a concrete allow or deny, the
    /// determining policies returned by this function are exactly the policies from
    /// [`TpeResponse::true_permits`] or [`TpeResponse::true_forbids`] respectively.
    ///
    /// If partial authorization does not reach a decision, then this function
    /// returns `None`. It's reasonable to treat this response as "no known
    /// determining policies", in which case you can call this function as
    /// `response.reason().into_iter().flatten()`.
    pub fn reason(&self) -> Option<impl Iterator<Item = &PolicyId>> {
        Some(self.0.reason()?.map(PolicyId::ref_cast))
    }

    /// Get the permit policies that did not reach a concrete value or error for the partial request.
    ///
    /// This function only returns the `PolicyId`s for residual policies.
    /// To access the residual policy conditions, use [`TpeResponse::residual_policies`].
    ///
    /// These policies could be determining policies _if_ the eventual
    /// concrete authorization decision is `Allow` _and_ they are satisfied by
    /// the concrete request. If the [`TpeResponse::decision`] is `Deny`, then
    /// they cannot be determining.
    pub fn residual_permits(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .residual_permits()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Get the permit policies that are concretely satisfied by the partial request.
    ///
    /// To properly interpret the ids returned from this function you need to
    /// consider them in the context of [`TpeResponse::decision`]:
    /// * For a concrete `Allow` decision, these are a subset of the concrete
    ///   determining policies and are exactly the policies returned by
    ///   [`TpeResponse::reason`].
    /// * For a concrete `Deny` decision, these are not determining policies. The
    ///   iterator may be empty if no permits were satisfied, or it may contain
    ///   satisfied permits which have been overridden by at least one satisfied
    ///   forbid policy.
    /// * For an unknown decision, these will be a subset of the determining
    ///   policies _if_ the eventual concrete authorization decision is `Allow`,
    ///   but they may still be overridden by any non-trivial residual forbid
    ///   policy.
    pub fn true_permits(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .true_permits()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Get the permit policies that are concretely not satisfied by the partial request.
    ///
    /// These policies evaluate to `false`, so they have no impact on the
    /// partial authorization decision or on any subsequent concrete decision
    /// after reauthorization.
    pub fn false_permits(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .false_permits()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Get the permit policies that encountered concrete errors for the partial request.
    ///
    /// These policies errored, so they have no impact on the partial
    /// authorization decision. Erroring policies are not generally expected
    /// since partial evaluation works only on _validated_ policies, but it is still
    /// possible to encounter errors, e.g., on integer overflow.
    pub fn error_permits(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .error_permits()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Get the forbid policies that did not reach a concrete value or error for the partial request.
    ///
    /// This function only returns the `PolicyId`s for residual policies.
    /// To access the residual policy conditions, use [`TpeResponse::residual_policies`].
    ///
    /// The presence of any residual forbids means that [`TpeResponse::decision`] _cannot_ return
    /// a concrete `Allow` decision. We do not have enough information to say that these forbid
    /// policies do not apply, so they might still override any satisfied permit policies.
    pub fn residual_forbids(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .residual_forbids()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Get the forbid policies that are concretely satisfied by the partial request.
    ///
    /// Presence of any satisfied forbids guarantees that they are exactly the
    /// policies returned by [`TpeResponse::reason`] and that [`TpeResponse::decision`]
    /// must return a concrete `Deny`.
    pub fn true_forbids(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .true_forbids()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Get the forbid policies that are concretely not satisfied by the partial request.
    ///
    /// These policies evaluate to `false`, so they have no impact on the
    /// partial authorization decision or on any subsequent concrete decision
    /// after reauthorization.
    pub fn false_forbids(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .false_forbids()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Get the forbid policies that encountered concrete errors for the partial request.
    ///
    /// These policies errored, so they have no impact on the partial
    /// authorization decision. Erroring policies are not generally expected
    /// since partial evaluation works only on _validated_ policies, but it is still
    /// possible to encounter errors, e.g., on integer overflow.
    pub fn error_forbids(&self) -> impl Iterator<Item = &PolicyId> {
        self.0
            .error_forbids()
            .map(|rp| PolicyId::ref_cast(rp.get_policy_id()))
    }

    /// Perform reauthorization, taking the residual policies and further
    /// evaluating them with a concrete request and entities.
    ///
    /// If [`TpeResponse::decision`] returns a decision, then reauthorization
    /// will always reach the same decision. If it does not, then this function
    /// allows you to provide any data omitted from the partial request in order
    /// to reach a concrete decision.
    pub fn reauthorize(
        &self,
        request: &Request,
        entities: &Entities,
    ) -> Result<api::Response, TpeReauthorizationError> {
        self.0
            .reauthorize(&request.0, &entities.0)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Returns an iterator of non-trivial (meaning more than just `true`
    /// or `false`, or an error) residuals as [`Policy`]s.
    ///
    /// This function is meant to allow inspecting non-trivial residuals. To get the complete set
    /// of residual policies that will be used for reauthorization, use [`TpeResponse::policies`]
    /// or [`TpeResponse::policy_set`].
    /// To find policies that reached a concrete value, use, e.g., [`TpeResponse::true_permits`].
    ///
    /// Each returned [`Policy`] inherits its [`PolicyId`] and
    /// annotations from the corresponding input policy. Its scope is
    /// unconstrained and its condition is a single `when` clause containing
    /// the residual expression.
    ///
    /// Call [`Policy::to_pst()`] on each result to get a [`pst::Policy`](crate::pst::Policy)
    /// for structured inspection.
    ///
    /// ```no_run
    /// # use cedar_policy::{PolicySet, PartialRequest, PartialEntities, Schema};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (policy_set, request, entities, schema) : (&PolicySet, &PartialRequest, &PartialEntities, &Schema) = panic!();
    /// let response = policy_set.tpe(&request, &entities, &schema)?;
    /// for policy in response.residual_policies() {
    ///     let pst_policy = policy.to_pst()?;
    ///     for clause in pst_policy.body().clauses() {
    ///         // inspect the residual expression via pst::Clause / pst::Expr
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// When inspecting these policies, be aware that they may contain
    /// [`pst::Expr::ResidualError`](crate::pst::Expr::ResidualError) nodes
    /// which do not normally exist in Cedar expressions. These represent
    /// subexpressions which are statically known to error; however, the whole
    /// residual policy might or might not error, regardless of whether it
    /// contains these nodes.
    pub fn residual_policies(&self) -> impl Iterator<Item = Policy> + '_ {
        self.0
            .residual_permits()
            .chain(self.0.residual_forbids())
            .map(|p| Policy::from_ast(p.clone().into()))
    }

    /// Return all residuals as [`Policy`]s, including concretely `true`, `false`, and error residuals.
    ///
    /// Each returned [`Policy`] inherits its [`PolicyId`](crate::PolicyId) and
    /// annotations from the corresponding input policy. Its scope is
    /// unconstrained and its condition is a single `when` clause containing
    /// the residual expression.
    ///
    /// Use [`TpeResponse::residual_policies`] to skip `true`, `false`, and error residuals.
    ///
    /// See [`TpeResponse::residual_policies`] for documentation on how to inspect policies using the PST.
    pub fn policies(&self) -> impl Iterator<Item = Policy> + '_ {
        self.0
            .policies()
            .map(|p| Policy::from_ast(p.clone().into()))
    }

    /// Return all residuals as a [`PolicySet`], including concretely `true`, `false`, and error residuals.
    ///
    /// This returns exactly the same policies as [`TpeResponse::policies`], but collected into a policy set.
    pub fn policy_set(&self) -> PolicySet {
        PolicySet::from_ast(self.0.policy_set())
    }

    /// Deprecated alias for [`TpeResponse::residual_policies`]
    #[deprecated(
        since = "4.12.0",
        note = "TpeResponse::residual_policies now returns only non-trivial residual policies"
    )]
    pub fn nontrivial_residual_policies(&'_ self) -> impl Iterator<Item = Policy> + '_ {
        self.residual_policies()
    }

    /// Get the residual policy for a specific [`PolicyId`], if it exists.
    ///
    /// See [`TpeResponse::residual_policies`] for documentation on how to inspect policies using the PST.
    pub fn get_policy(&self, id: &PolicyId) -> Option<Policy> {
        self.0
            .get_residual_policy(id.as_ref())
            .map(|p| Policy::from_ast(p.clone().into()))
    }
}

/// Entity loader trait for batched evaluation.
///
/// Loads entities on demand, returning `None` for missing entities.
/// The `load_entities` function must load all requested entities,
/// and must compute and include all ancestors of the requested entities.
/// Loading more entities than requested is allowed.
#[doc = include_str!("../../experimental_warning.md")]
pub trait EntityLoader {
    /// Load all entities for the given set of entity UIDs.
    /// Returns a map from [`EntityUid`] to [`Option<Entity>`], where `None` indicates
    /// the entity does not exist.
    fn load_entities(&mut self, uids: &HashSet<EntityUid>) -> HashMap<EntityUid, Option<Entity>>;
}

/// Wrapper struct used to convert an [`EntityLoader`] to an `EntityLoaderInternal`
struct EntityLoaderWrapper<'a>(&'a mut dyn EntityLoader);

impl EntityLoaderInternal for EntityLoaderWrapper<'_> {
    fn load_entities(
        &mut self,
        uids: &HashSet<ast::EntityUID>,
    ) -> HashMap<ast::EntityUID, Option<ast::Entity>> {
        let ids = uids
            .iter()
            .map(|id| EntityUid::ref_cast(id).clone())
            .collect();
        self.0
            .load_entities(&ids)
            .into_iter()
            .map(|(uid, entity)| (uid.0, entity.map(|e| e.0)))
            .collect()
    }
}

/// Simple entity loader implementation that loads from a pre-existing Entities store
#[doc = include_str!("../../experimental_warning.md")]
#[derive(Debug)]

pub struct TestEntityLoader<'a> {
    entities: &'a Entities,
}

impl<'a> TestEntityLoader<'a> {
    /// Create a new [`TestEntityLoader`] from an existing Entities store
    pub fn new(entities: &'a Entities) -> Self {
        Self { entities }
    }
}

impl EntityLoader for TestEntityLoader<'_> {
    fn load_entities(&mut self, uids: &HashSet<EntityUid>) -> HashMap<EntityUid, Option<Entity>> {
        uids.iter()
            .map(|uid| {
                let entity = self.entities.get(uid).cloned();
                (uid.clone(), entity)
            })
            .collect()
    }
}

impl PolicySet {
    /// Perform type-aware partial evaluation on this [`PolicySet`].
    ///
    /// If successful, the result is a [`TpeResponse`] containing the authorization decision, if
    /// one was reached, and residual policies ready for re-authorization. Use [`TpeResponse::decision`]
    /// to check the decision and [`TpeResponse::residual_policies`] to get the residuals as
    /// [`Policy`] objects. You can then call [`Policy::to_pst`] to convert them to [`pst::Policy`](crate::pst::Policy)
    /// for structured inspection of the residual expression tree.
    ///
    /// Partial entities and requests must be used with the schema they were built with; another
    /// schema may give wrong results.
    #[doc = include_str!("../../experimental_warning.md")]
    pub fn tpe<'a>(
        &self,
        request: &'a PartialRequest,
        entities: &'a PartialEntities,
        schema: &'a Schema,
    ) -> Result<TpeResponse<'a>, tpe_err::TpeError> {
        use cedar_policy_core::tpe::is_authorized;
        let ps = &self.ast;
        let res = is_authorized(ps, &request.0, &entities.0, &schema.0)?;
        Ok(TpeResponse(res))
    }

    /// Like [`Authorizer::is_authorized`] but uses an [`EntityLoader`] to load
    /// entities on demand.
    ///
    /// Calls `loader` at most `max_iters` times, returning
    /// early if an authorization result is reached.
    /// Otherwise, it iterates `max_iters` times and returns
    /// a partial result.
    ///
    #[doc = include_str!("../../experimental_warning.md")]
    pub fn is_authorized_batched(
        &self,
        query: &Request,
        schema: &Schema,
        loader: &mut dyn EntityLoader,
        max_iters: u32,
    ) -> Result<Decision, BatchedEvalError> {
        is_authorized_batched(
            &query.0,
            &self.ast,
            &schema.0,
            &mut EntityLoaderWrapper(loader),
            max_iters,
        )
    }

    /// Perform a permission query on the resource
    #[doc = include_str!("../../experimental_warning.md")]
    pub fn query_resource(
        &self,
        request: &ResourceQueryRequest,
        entities: &Entities,
        schema: &Schema,
    ) -> Result<impl Iterator<Item = EntityUid>, PermissionQueryError> {
        // Ahead of entity validation.
        schema.0.check_complete().map_err(tpe_err::TpeError::from)?;
        let partial_entities = PartialEntities::from_concrete(entities.clone(), schema)?;
        let tpe_response = self.tpe(&request.request, &partial_entities, schema)?;
        let policies = tpe_response.policy_set();
        match tpe_response.decision() {
            Some(Decision::Allow) => Ok(entities
                .iter()
                .filter(|entity| entity.0.uid().entity_type() == request.request.0.resource_type())
                .map(Entity::uid)
                .collect_vec()
                .into_iter()),
            Some(Decision::Deny) => Ok(vec![].into_iter()),
            None => Ok(entities
                .iter()
                .filter(|entity| entity.0.uid().entity_type() == request.request.0.resource_type())
                .filter(|entity| {
                    #[expect(
                        clippy::unwrap_used, reason = "`to_request` cannot panic because we do not pass a schema. However, the correctness of the authorization
                        decision depends on having valid a request and entities, but we do not do any validation here. Entities were already validated by
                        `PartialEntities::from_concrete`. The request was _mostly_ validated by its constructor, but the concrete request could still be invalid
                        if the resource entity is an enum entity and the id is not an instance of that enum. This cannot happen here because we draw candidate
                        resources from the entities, which we know are valid."
                    )]
                    let req = request.to_request(entity.uid().id().clone(), None).unwrap();
                    let authorizer = Authorizer::new();
                    let auth_response = authorizer
                        .is_authorized(
                            &req,
                            &policies,
                            entities,
                        );
                    auth_response.decision() == Decision::Allow
                })
                .map(Entity::uid)
                .collect_vec()
                .into_iter()),
        }
    }

    /// Perform a permission query on the principal
    #[doc = include_str!("../../experimental_warning.md")]
    pub fn query_principal(
        &self,
        request: &PrincipalQueryRequest,
        entities: &Entities,
        schema: &Schema,
    ) -> Result<impl Iterator<Item = EntityUid>, PermissionQueryError> {
        // Ahead of entity validation.
        schema.0.check_complete().map_err(tpe_err::TpeError::from)?;
        let partial_entities = PartialEntities::from_concrete(entities.clone(), schema)?;
        let tpe_response = self.tpe(&request.request, &partial_entities, schema)?;
        let policies = tpe_response.policy_set();
        match tpe_response.decision() {
            Some(Decision::Allow) => Ok(entities
                .iter()
                .filter(|entity| entity.0.uid().entity_type() == request.request.0.principal_type())
                .map(Entity::uid)
                .collect_vec()
                .into_iter()),
            Some(Decision::Deny) => Ok(vec![].into_iter()),
            None => Ok(entities
                .iter()
                .filter(|entity| entity.0.uid().entity_type() == request.request.0.principal_type())
                .filter(|entity| {
                    #[expect(
                        clippy::unwrap_used, reason = "`to_request` cannot panic because we do not pass a schema. However, the correctness of the authorization
                        decision depends on having valid a request and entities, but we do not do any validation here. Entities were already validated by
                        `PartialEntities::from_concrete`. The request was _mostly_ validated by its constructor, but the concrete request could still be invalid
                        if the principal entity is an enum entity and the id is not an instance of that enum. This cannot happen here because we draw candidate
                        principals from the entities, which we know are valid."
                    )]
                    let req = request.to_request(entity.uid().id().clone(), None).unwrap();
                    let authorizer = Authorizer::new();
                    let auth_response = authorizer
                        .is_authorized(
                            &req,
                            &policies,
                            entities,
                        );
                    auth_response.decision() == Decision::Allow
                })
                .map(Entity::uid)
                .collect_vec()
                .into_iter()),
        }
    }

    /// Given a [`ActionQueryRequest`] (a partial request without a concrete
    /// action) enumerate actions in the schema which might be authorized
    /// for that request.
    ///
    /// Each action is returned with a partial authorization decision.  If
    /// the action is definitely authorized, then it is `Some(Decision::Allow)`.
    /// If we did not reach a concrete authorization decision, then it is
    /// `None`. Actions which are definitely not authorized (i.e., the
    /// decision is `Some(Decision::Deny)`) are not returned by this
    /// function. It is also possible that some actions without a concrete
    /// authorization decision are never authorized if the residual
    /// expressions after partial evaluation are not satisfiable.
    ///
    /// If the partial request for a particular action is invalid (e.g., the
    /// action does not apply to the type of principal and resource), then
    /// that action is not included in the result regardless of whether a
    /// request with that action would be authorized.
    ///
    /// ```
    /// # use cedar_policy::{PolicySet, Schema, ActionQueryRequest, PartialEntities, PartialEntityUid, Decision, EntityUid, Entities};
    /// # use std::str::FromStr;
    /// # let policies = PolicySet::from_str(r#"
    /// #     permit(principal, action == Action::"edit", resource) when { context.should_allow };
    /// #     permit(principal, action == Action::"view", resource);
    /// # "#).unwrap();
    /// # let schema = Schema::from_str("
    /// #     entity User, Photo;
    /// #     action view, edit appliesTo {
    /// #       principal: User,
    /// #       resource: Photo,
    /// #       context: { should_allow: Bool, }
    /// #     };
    /// # ").unwrap();
    /// # let entities = PartialEntities::empty();
    ///
    /// // Construct a request for a concrete principal and resource, but leaving the context unknown so
    /// // that we can see all actions that might be authorized for some context.
    /// let request = ActionQueryRequest::new(
    ///     PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
    ///     PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
    ///     None,
    ///     schema,
    /// ).unwrap();
    ///
    /// // All actions which might be allowed for this principal and resource.
    /// // The exact authorization result may depend on currently unknown
    /// // context and entity data.
    /// let possibly_allowed_actions: Vec<&EntityUid> =
    ///     policies.query_action(&request, &entities)
    ///             .unwrap()
    ///             .map(|(a, _)| a)
    ///             .collect();
    /// # let mut possibly_allowed_actions = possibly_allowed_actions;
    /// # possibly_allowed_actions.sort();
    /// # assert_eq!(&possibly_allowed_actions, &[&r#"Action::"edit""#.parse().unwrap(), &r#"Action::"view""#.parse().unwrap()]);
    ///
    /// // These actions are definitely allowed for this principal and resource.
    /// // These will be allowed for _any_ context.
    /// let allowed_actions: Vec<&EntityUid> =
    ///     policies.query_action(&request, &entities).unwrap()
    ///             .filter(|(_, resp)| resp == &Some(Decision::Allow))
    ///             .map(|(a, _)| a)
    ///             .collect();
    /// # assert_eq!(&allowed_actions, &[&r#"Action::"view""#.parse().unwrap()]);
    /// ```
    #[doc = include_str!("../../experimental_warning.md")]
    pub fn query_action<'a>(
        &self,
        request: &'a ActionQueryRequest,
        entities: &PartialEntities,
    ) -> Result<impl Iterator<Item = (&'a EntityUid, Option<Decision>)>, PermissionQueryError> {
        // An external action applies to nothing, so it never reaches `tpe`.
        request
            .schema
            .0
            .check_complete()
            .map_err(tpe_err::TpeError::from)?;
        let mut authorized_actions = Vec::new();
        // We only consider actions that apply to the type of the requested
        // principal and resource. Any requests for different actions would
        // be invalid, so they should never be authorized. Not however that
        // an authorization request for _could_ return `Allow` if the caller
        // ignores the request validation error.
        for action in request
            .schema
            .0
            .actions_for_principal_and_resource(&request.principal.0.ty, &request.resource.0.ty)
        {
            // If we fail to construct a partial request, then the partial context is not valid for
            // the context type declared for this action. This action should never be authorized,
            // but with the same caveats about invalid requests.
            if let Some(partial_request) = request.partial_request(action.clone().into()) {
                let decision = self
                    .tpe(&partial_request, entities, &request.schema)?
                    .decision();
                if decision != Some(Decision::Deny) {
                    authorized_actions.push((RefCast::ref_cast(action), decision));
                }
            }
        }
        Ok(authorized_actions.into_iter())
    }
}

#[cfg(test)]
mod tpe_tests {
    use std::collections::HashSet;
    use std::str::FromStr;

    use cedar_policy_core::entities::conformance::err::EntitySchemaConformanceError;
    use cedar_policy_core::tpe::err::{EntitiesError, EntityValidationError};
    use cool_asserts::assert_matches;

    use crate::{
        Context, PartialContext, PartialEntity, PartialEntityError, PartialEntityUid,
        PartialRecord, PartialRequest, PartialRequestCreationError, RequestValidationError,
        RestrictedExpression, Schema,
    };

    #[test]
    fn undeclared_action_with_concrete_context() {
        let schema = Schema::from_str("entity A;").unwrap();
        let action = r#"Action::"nope""#.parse().unwrap();
        let context = PartialContext::from_concrete(&Context::empty(), &action, &schema).unwrap();
        assert_matches!(
            PartialRequest::new(
                PartialEntityUid::new("A".parse().unwrap(), None),
                action,
                PartialEntityUid::new("A".parse().unwrap(), None),
                context,
                &schema,
            ),
            Err(PartialRequestCreationError::Validation(
                RequestValidationError::UndeclaredAction(_)
            ))
        );
    }

    #[test]
    fn entity_construction() {
        let schema = Schema::from_str(
            r"
            entity A in B tags Long;
            entity B;
        ",
        )
        .unwrap();
        PartialEntity::new(
            r#"A::"foo""#.parse().unwrap(),
            PartialRecord::unknown(),
            Some(HashSet::from_iter([r#"B::"b""#.parse().unwrap()])),
            PartialRecord::new([("", RestrictedExpression::new_long(1).into())]),
            &schema,
        )
        .unwrap();
        assert_matches!(
            PartialEntity::new(
                r#"A::"foo""#.parse().unwrap(),
                PartialRecord::unknown(),
                Some(HashSet::from_iter([r#"C::"c""#.parse().unwrap()])),
                PartialRecord::new([("", RestrictedExpression::new_long(1).into())]),
                &schema,
            ),
            Err(PartialEntityError::Entities(EntitiesError::Validation(
                EntityValidationError::Concrete(EntitySchemaConformanceError::InvalidAncestorType(
                    _
                ))
            )))
        );
        assert_matches!(
            PartialEntity::new(
                r#"A::"foo""#.parse().unwrap(),
                PartialRecord::unknown(),
                Some(HashSet::from_iter([r#"B::"b""#.parse().unwrap()])),
                PartialRecord::new([("", RestrictedExpression::new_bool(true).into())]),
                &schema,
            ),
            Err(PartialEntityError::Entities(EntitiesError::Validation(
                EntityValidationError::Concrete(EntitySchemaConformanceError::TypeMismatch(_))
            )))
        );
        assert_matches!(
            PartialEntity::new(
                r#"A::"foo""#.parse().unwrap(),
                PartialRecord::unknown(),
                Some(HashSet::from_iter([r#"B::"b""#.parse().unwrap()])),
                PartialRecord::new([(
                    "",
                    RestrictedExpression::from_str(r#"decimal("bogus")"#)
                        .unwrap()
                        .into()
                )]),
                &schema,
            ),
            Err(PartialEntityError::Evaluation(_))
        );
    }

    mod streaming_service {
        use std::str::FromStr;

        use cedar_policy_core::{
            authorizer::Decision, tpe::err::EntitiesError, tpe::value::AttrState,
        };
        use cool_asserts::assert_matches;
        use itertools::Itertools;
        use similar_asserts::assert_eq;

        use crate::{
            ActionConstraint, ActionQueryRequest, Context, Entities, EntityId, EntityUid,
            PartialContext, PartialEntities, PartialEntity, PartialEntityUid, PartialRecord,
            PartialRequest, PolicySet, PrincipalConstraint, PrincipalQueryRequest, Request,
            ResourceConstraint, ResourceQueryRequest, RestrictedExpression, Schema,
        };

        #[test]
        fn entities_construction() {
            let schema = schema();
            PartialEntity::new(
                r#"Movie::"foo""#.parse().unwrap(),
                PartialRecord::unknown(),
                None,
                PartialRecord::unknown(),
                &schema,
            )
            .unwrap();
            PartialEntity::new(
                r#"Show::"foo""#.parse().unwrap(),
                PartialRecord::new([
                    ("isFree", RestrictedExpression::new_bool(true).into()),
                    (
                        "releaseDate",
                        RestrictedExpression::new_datetime("2025-01-01").into(),
                    ),
                    (
                        "isEarlyAccess",
                        RestrictedExpression::new_bool(false).into(),
                    ),
                ]),
                None,
                PartialRecord::unknown(),
                &schema,
            )
            .unwrap();

            assert_matches!(
                PartialEntity::new(
                    r#"Show::"foo""#.parse().unwrap(),
                    PartialRecord::new([
                        ("isFree", RestrictedExpression::new_bool(true).into()),
                        (
                            "isEarlyAccess",
                            RestrictedExpression::new_bool(false).into()
                        ),
                    ]),
                    None,
                    PartialRecord::unknown(),
                    &schema
                ),
                // Applying the schema closes the record, filling in the omitted required
                // `releaseDate` as `Present`.
                Ok(e) => {
                    let attrs = e.0.attrs();
                    assert_eq!(attrs.attr("isFree"), &AttrState::Value(true.into()));
                    assert_eq!(attrs.attr("isEarlyAccess"), &AttrState::Value(false.into()));
                    assert_eq!(attrs.attr("releaseDate"), &AttrState::Present);
                    assert_eq!(attrs.attr("undeclared"), &AttrState::Absent);
                }
            );

            let e1 = PartialEntity::new(
                r#"Show::"foo""#.parse().unwrap(),
                PartialRecord::new([
                    ("isFree", RestrictedExpression::new_bool(true).into()),
                    (
                        "releaseDate",
                        RestrictedExpression::new_datetime("2025-01-01").into(),
                    ),
                    (
                        "isEarlyAccess",
                        RestrictedExpression::new_bool(false).into(),
                    ),
                ]),
                None,
                PartialRecord::unknown(),
                &schema,
            )
            .unwrap();
            let e2 = PartialEntity::new(
                r#"Subscriber::"a""#.parse().unwrap(),
                PartialRecord::unknown(),
                None,
                PartialRecord::unknown(),
                &schema,
            )
            .unwrap();
            PartialEntities::from_partial_entities([e1.clone(), e2.clone()], &schema).unwrap();
            let e3 = PartialEntity::new(
                r#"Show::"foo""#.parse().unwrap(),
                PartialRecord::new([
                    ("isFree", RestrictedExpression::new_bool(true).into()),
                    (
                        "releaseDate",
                        RestrictedExpression::new_datetime("2025-01-01").into(),
                    ),
                    ("isEarlyAccess", RestrictedExpression::new_bool(true).into()),
                ]),
                None,
                PartialRecord::unknown(),
                &schema,
            )
            .unwrap();
            assert_matches!(
                PartialEntities::from_partial_entities([e1, e2, e3], &schema),
                Err(EntitiesError::Duplicate(_)),
            );
        }

        #[track_caller]
        fn schema() -> Schema {
            Schema::from_cedarschema_str(
                r"
            // Types
type Subscription = {
  tier: String
};
type Profile = {
  isKid: Bool
};

// Entities
entity FreeMember;
entity Subscriber = {
  subscription: Subscription,
  profile: Profile
};
entity Movie = {
  isFree: Bool,
  needsRentOrBuy: Bool,
  isOscarNominated: Bool
};
entity Show = {
  isFree: Bool,
  releaseDate: datetime,
  isEarlyAccess: Bool
};

// Actions for content in general
action watch
  appliesTo {
    principal: [FreeMember, Subscriber],
    resource: [Movie, Show],
    context: {
      now: {
        datetime: datetime,
        localTimeOffset: duration
      }
    }
  };

// Actions for movies only
action rent, buy
  appliesTo {
    principal: [FreeMember, Subscriber],
    resource: Movie,
    context: {
      now: {
        datetime: datetime
      }
    }
  };
            ",
            )
            .unwrap()
            .0
        }

        #[track_caller]
        fn policy_set() -> PolicySet {
            PolicySet::from_str(
                r#"
            // Subscriber Content Access (Shows)
@id("subscriber-content-access/show")
permit (
  principal is Subscriber,
  action == Action::"watch",
  resource is Show
)
unless
{ resource.isEarlyAccess && context.now.datetime < resource.releaseDate };

// Subscriber Content Access (Movies)
@id("subscriber-content-access/movie")
permit (
  principal is Subscriber,
  action == Action::"watch",
  resource is Movie
)
unless { resource.needsRentOrBuy };

// Free Content Access
@id("free-content-access")
permit (
  principal is FreeMember,
  action == Action::"watch",
  resource
)
when { resource.isFree };

// Promo: Rent/Buy Oscar-Nominated Movies Until the Oscars
@id("rent-buy-oscar-movie")
permit (
  principal is Subscriber,
  action in [Action::"rent", Action::"buy"],
  resource is Movie
)
when
{
  resource.isOscarNominated &&
  context.now.datetime >= datetime("2025-02-02T19:00:00-0500") &&
  context.now.datetime < datetime(
      "2025-03-02T19:00:00-0500"
    ) // Oscars Night
};

// Early Access (24h) to Shows for Premium Subscribers
@id("early-access-show")
permit (
  principal is Subscriber,
  action == Action::"watch",
  resource is Show
)
when
{
  resource.isEarlyAccess &&
  principal.subscription.tier == "premium" &&
  context.now.datetime >= resource.releaseDate.offset(duration("-24h"))
};

// Forbid Bedtime Access to Kid Profile
@id("forbid-bedtime-watch-kid-profile")
forbid (
  principal is Subscriber,
  action == Action::"watch",
  resource
)
when { principal.profile.isKid }
unless
{
  // `toTime()` returns the duration modulo one day (i.e., it ignores the "date"
  // component). Here, we use it to calculate the subscriber's local time and
  // compare the result against durations that represent 6:00AM and 9:00PM.
  duration("6h") <= context.now
    .datetime
    .offset
    (
      context.now.localTimeOffset
    )
    .toTime
    (
    ) &&
  context.now.datetime.offset(context.now.localTimeOffset).toTime() <= duration(
      "21h"
    )
};
            "#,
            )
            .unwrap()
        }

        #[track_caller]
        fn entities() -> Entities {
            Entities::from_json_value(
                serde_json::json!(
                                [
                    {
                        "uid": {
                            "type": "Subscriber",
                            "id": "Alice"
                        },
                        "attrs": {
                            "subscription" : {
                                "tier": "standard"
                            },
                            "profile" : {
                                "isKid": false
                            }
                        },
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "FreeMember",
                            "id": "Bob"
                        },
                        "attrs": {},
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "Subscriber",
                            "id": "Charlie"
                        },
                        "attrs": {
                            "subscription" : {
                                "tier": "premium"
                            },
                            "profile" : {
                                "isKid": false
                            }
                        },
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "Subscriber",
                            "id": "Dave"
                        },
                        "attrs": {
                            "subscription" : {
                                "tier": "standard"
                            },
                            "profile" : {
                                "isKid": true
                            }
                        },
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "Movie",
                            "id": "The Godparent"
                        },
                        "attrs": {
                            "isFree" : true,
                            "needsRentOrBuy" : false,
                            "isOscarNominated": true
                        },
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "Movie",
                            "id": "The Gleaming"
                        },
                        "attrs": {
                            "isFree" : false,
                            "needsRentOrBuy" : false,
                            "isOscarNominated": false
                        },
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "Movie",
                            "id": "Devilish"
                        },
                        "attrs": {
                            "isFree" : false,
                            "needsRentOrBuy" : true,
                            "isOscarNominated": true
                        },
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "Show",
                            "id": "Buddies"
                        },
                        "attrs": {
                            "isFree" : false,
                            "releaseDate": "2024-10-10",
                            "isEarlyAccess": false
                        },
                        "parents": []
                    },
                    {
                        "uid": {
                            "type": "Show",
                            "id": "Breach"
                        },
                        "attrs": {
                            "isFree" : false,
                            "releaseDate": "2025-02-21",
                            "isEarlyAccess": true
                        },
                        "parents": []
                    }
                ]
                            ),
                Some(&schema()),
            )
            .unwrap()
        }

        #[test]
        fn run_tpe() {
            let schema = schema();
            let request = PartialRequest::new(
                PartialEntityUid::from_concrete(r#"Subscriber::"Alice""#.parse().unwrap()),
                r#"Action::"watch""#.parse().unwrap(),
                PartialEntityUid::new("Movie".parse().unwrap(), None),
                PartialContext::from_concrete(
                    &Context::from_pairs([(
                        "now".into(),
                        RestrictedExpression::new_record([
                            (
                                "datetime".into(),
                                RestrictedExpression::from_str(r#"datetime("2025-07-22")"#)
                                    .unwrap(),
                            ),
                            (
                                "localTimeOffset".into(),
                                RestrictedExpression::from_str(r#"duration("0h")"#).unwrap(),
                            ),
                        ])
                        .unwrap(),
                    )])
                    .unwrap(),
                    &r#"Action::"watch""#.parse().unwrap(),
                    &schema,
                )
                .unwrap(),
                &schema,
            )
            .unwrap();
            let policies = policy_set();
            let partial_entities = PartialEntities::from_concrete(entities(), &schema).unwrap();

            let response = policies
                .tpe(&request, &partial_entities, &schema)
                .expect("tpe should succeed");

            assert_eq!(response.policies().count(), policies.num_of_policies());
            for p in response.residual_policies() {
                assert_matches!(p.action_constraint(), ActionConstraint::Any);
                assert_matches!(p.principal_constraint(), PrincipalConstraint::Any);
                assert_matches!(p.resource_constraint(), ResourceConstraint::Any);
            }
            assert_eq!(
                response
                    .residual_policies()
                    .next()
                    .unwrap()
                    .annotation("id")
                    .unwrap(),
                "subscriber-content-access/movie"
            );

            assert_eq!(response.decision(), None);
            assert!(response.reason().is_none());

            let request = Request::new(
                EntityUid::from_type_name_and_id(
                    "Subscriber".parse().unwrap(),
                    EntityId::new("Alice"),
                ),
                r#"Action::"watch""#.parse().unwrap(),
                EntityUid::from_type_name_and_id(
                    "Movie".parse().unwrap(),
                    EntityId::new("The Godparent"),
                ),
                Context::from_pairs([(
                    "now".into(),
                    RestrictedExpression::new_record([
                        (
                            "datetime".into(),
                            RestrictedExpression::from_str(r#"datetime("2025-07-22")"#).unwrap(),
                        ),
                        (
                            "localTimeOffset".into(),
                            RestrictedExpression::from_str(r#"duration("0h")"#).unwrap(),
                        ),
                    ])
                    .unwrap(),
                )])
                .unwrap(),
                Some(&schema),
            )
            .unwrap();
            assert_matches!(response.reauthorize(&request, &entities()), Ok(res) => {
                assert_eq!(res.decision(), Decision::Allow);
            });

            let request = Request::new(
                EntityUid::from_type_name_and_id(
                    "Subscriber".parse().unwrap(),
                    EntityId::new("Alice"),
                ),
                r#"Action::"watch""#.parse().unwrap(),
                EntityUid::from_type_name_and_id(
                    "Movie".parse().unwrap(),
                    EntityId::new("Devilish"),
                ),
                Context::from_pairs([(
                    "now".into(),
                    RestrictedExpression::new_record([
                        (
                            "datetime".into(),
                            RestrictedExpression::from_str(r#"datetime("2025-07-22")"#).unwrap(),
                        ),
                        (
                            "localTimeOffset".into(),
                            RestrictedExpression::from_str(r#"duration("0h")"#).unwrap(),
                        ),
                    ])
                    .unwrap(),
                )])
                .unwrap(),
                Some(&schema),
            )
            .unwrap();
            assert_matches!(response.reauthorize(&request, &entities()), Ok(res) => {
                assert_eq!(res.decision(), Decision::Deny);
            });
        }

        // Api test: `TpeResponse::policy_set` agrees with `TpeResponse::policies`, as
        // documented. It returns residuals.
        #[test]
        fn policy_set_returns_residuals() {
            let schema = schema();
            let request = PartialRequest::new(
                PartialEntityUid::from_concrete(r#"Subscriber::"Alice""#.parse().unwrap()),
                r#"Action::"watch""#.parse().unwrap(),
                // Unknown resource of type `Movie`.
                PartialEntityUid::new("Movie".parse().unwrap(), None),
                PartialContext::from_concrete(
                    &Context::from_pairs([(
                        "now".into(),
                        RestrictedExpression::new_record([
                            (
                                "datetime".into(),
                                RestrictedExpression::from_str(r#"datetime("2025-07-22")"#)
                                    .unwrap(),
                            ),
                            (
                                "localTimeOffset".into(),
                                RestrictedExpression::from_str(r#"duration("0h")"#).unwrap(),
                            ),
                        ])
                        .unwrap(),
                    )])
                    .unwrap(),
                    &r#"Action::"watch""#.parse().unwrap(),
                    &schema,
                )
                .unwrap(),
                &schema,
            )
            .unwrap();
            let policies = policy_set();
            let partial_entities = PartialEntities::from_json_value(
                serde_json::json!([
                    {
                        "uid": { "type": "Subscriber", "id": "Alice" },
                        "attrs": {
                            "subscription": { "tier": "standard" },
                            "profile": { "isKid": false }
                        },
                        "parents": []
                    }
                ]),
                &schema,
            )
            .unwrap();

            let response = policies
                .tpe(&request, &partial_entities, &schema)
                .expect("tpe should succeed");
            assert_eq!(response.decision(), None);

            let residual_set = response.policy_set();

            // `policy_set` includes all residuals (true/false/error + non-trivial).
            assert_eq!(residual_set.num_of_policies(), policies.num_of_policies());

            // Every policy in the set must have unconstrained scopes (given the current
            // partial evaluation's implementation)
            for p in residual_set.policies() {
                assert_matches!(p.action_constraint(), ActionConstraint::Any);
                assert_matches!(p.principal_constraint(), PrincipalConstraint::Any);
                assert_matches!(p.resource_constraint(), ResourceConstraint::Any);
            }

            // `policy_set` returns exactly the same policies as `policies`.
            let mut from_policies: Vec<(String, String)> = response
                .policies()
                .map(|p| (p.id().to_string(), p.to_cedar().unwrap()))
                .collect();
            from_policies.sort();
            let mut from_set: Vec<(String, String)> = residual_set
                .policies()
                .map(|p| (p.id().to_string(), p.to_cedar().unwrap()))
                .collect();
            from_set.sort();
            assert_eq!(from_set, from_policies);
        }

        #[test]
        fn query_resource() {
            let schema = schema();
            let policies = policy_set();
            let request = ResourceQueryRequest::new(
                r#"Subscriber::"Alice""#.parse().unwrap(),
                r#"Action::"watch""#.parse().unwrap(),
                "Movie".parse().unwrap(),
                Context::from_pairs([(
                    "now".into(),
                    RestrictedExpression::new_record([
                        (
                            "datetime".into(),
                            RestrictedExpression::from_str(r#"datetime("2025-07-22")"#).unwrap(),
                        ),
                        (
                            "localTimeOffset".into(),
                            RestrictedExpression::from_str(r#"duration("0h")"#).unwrap(),
                        ),
                    ])
                    .unwrap(),
                )])
                .unwrap(),
                &schema,
            )
            .unwrap();

            // The two movies do not need rent or buy and hence satisfy the
            // residual policy
            let movies = policies
                .query_resource(&request, &entities(), &schema)
                .unwrap()
                .sorted()
                .collect_vec();
            assert_eq!(
                movies,
                &[
                    EntityUid::from_str(r#"Movie::"The Gleaming""#).unwrap(),
                    EntityUid::from_str(r#"Movie::"The Godparent""#).unwrap(),
                ]
            );
        }

        #[test]
        fn query_principal() {
            let schema = schema();
            let policies = policy_set();

            let request = PrincipalQueryRequest::new(
                "Subscriber".parse().unwrap(),
                r#"Action::"watch""#.parse().unwrap(),
                r#"Movie::"The Godparent""#.parse().unwrap(),
                Context::from_pairs([(
                    "now".into(),
                    RestrictedExpression::new_record([
                        (
                            "datetime".into(),
                            RestrictedExpression::from_str(r#"datetime("2025-07-22")"#).unwrap(),
                        ),
                        (
                            "localTimeOffset".into(),
                            RestrictedExpression::from_str(r#"duration("0h")"#).unwrap(),
                        ),
                    ])
                    .unwrap(),
                )])
                .unwrap(),
                &schema,
            )
            .unwrap();

            let subscribers = policies
                .query_principal(&request, &entities(), &schema)
                .unwrap()
                .sorted()
                .collect_vec();
            assert_eq!(
                subscribers,
                &[
                    EntityUid::from_str(r#"Subscriber::"Alice""#).unwrap(),
                    EntityUid::from_str(r#"Subscriber::"Charlie""#).unwrap(),
                ]
            );
        }

        #[test]
        fn query_action_alice() {
            let schema = schema();
            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"Subscriber::"Alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Movie::"The Godparent""#.parse().unwrap()),
                None,
                schema.clone(),
            )
            .unwrap();

            let policies = policy_set();
            let mut actions: Vec<_> = policies
                .query_action(
                    &request,
                    &PartialEntities::from_concrete(entities(), &schema).unwrap(),
                )
                .unwrap()
                .collect();
            actions.sort_by_key(|(a, _)| *a);
            assert_eq!(
                actions,
                vec![
                    (&r#"Action::"buy""#.parse().unwrap(), None),
                    (&r#"Action::"rent""#.parse().unwrap(), None),
                    (
                        &r#"Action::"watch""#.parse().unwrap(),
                        Some(Decision::Allow)
                    ),
                ]
            );
        }

        #[test]
        fn query_action_bob_free() {
            let schema = schema();
            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"FreeMember::"Bob""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Movie::"The Godparent""#.parse().unwrap()),
                None,
                schema.clone(),
            )
            .unwrap();

            let policies = policy_set();
            let actions: Vec<_> = policies
                .query_action(
                    &request,
                    &PartialEntities::from_concrete(entities(), &schema).unwrap(),
                )
                .unwrap()
                .collect();
            assert_eq!(
                actions,
                vec![(
                    &r#"Action::"watch""#.parse().unwrap(),
                    Some(Decision::Allow)
                ),]
            );
        }

        #[test]
        fn query_action_bob_not_free() {
            let schema = schema();
            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"FreeMember::"Bob""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Movie::"The Gleaming""#.parse().unwrap()),
                None,
                schema.clone(),
            )
            .unwrap();

            let policies = policy_set();
            let actions: Vec<_> = policies
                .query_action(
                    &request,
                    &PartialEntities::from_concrete(entities(), &schema).unwrap(),
                )
                .unwrap()
                .collect();
            assert_eq!(actions, vec![]);
        }
    }

    mod github {
        use std::{
            collections::{HashMap, HashSet},
            str::FromStr,
        };

        use cedar_policy_core::tpe::err::TpeError;
        use cedar_policy_core::{authorizer::Decision, batched_evaluator::err::BatchedEvalError};
        use cool_asserts::assert_matches;
        use itertools::Itertools;
        use similar_asserts::assert_eq;

        use crate::{
            ActionQueryRequest, Context, Entities, EntityUid, PartialEntities, PartialEntityUid,
            PolicySet, PrincipalQueryRequest, Request, ResourceQueryRequest, RestrictedExpression,
            Schema, TestEntityLoader,
        };

        #[track_caller]
        fn schema() -> Schema {
            Schema::from_str(
                r#"
            entity Team, UserGroup in [UserGroup];
entity Issue  = {
  "repo": Repository,
  "reporter": User,
};
entity Org  = {
  "members": UserGroup,
  "owners": UserGroup,
};
entity Repository  = {
  "admins": UserGroup,
  "maintainers": UserGroup,
  "readers": UserGroup,
  "triagers": UserGroup,
  "writers": UserGroup,
};
entity User in [UserGroup, Team];

action push, pull, fork appliesTo {
  principal: [User],
  resource: [Repository]
};
action assign_issue, delete_issue, edit_issue appliesTo {
  principal: [User],
  resource: [Issue]
};
action add_reader, add_writer, add_maintainer, add_admin, add_triager appliesTo {
  principal: [User],
  resource: [Repository]
};
            "#,
            )
            .unwrap()
        }

        fn policy_set() -> PolicySet {
            PolicySet::from_str(
                r#"
                //Actions for readers
permit (
  principal,
  action == Action::"pull",
  resource
)
when { principal in resource.readers };

permit (
  principal,
  action == Action::"fork",
  resource
)
when { principal in resource.readers };

permit (
  principal,
  action == Action::"delete_issue",
  resource
)
when { principal in resource.repo.readers && principal == resource.reporter };

permit (
  principal,
  action == Action::"edit_issue",
  resource
)
when { principal in resource.repo.readers && principal == resource.reporter };

//Actions for triagers
permit (
  principal,
  action == Action::"assign_issue",
  resource
)
when { principal in resource.repo.triagers };

//Actions for writers
permit (
  principal,
  action == Action::"push",
  resource
)
when { principal in resource.writers };

permit (
  principal,
  action == Action::"edit_issue",
  resource
)
when { principal in resource.repo.writers };

//Actions for maintainers
permit (
  principal,
  action == Action::"delete_issue",
  resource
)
when { principal in resource.repo.maintainers };

//Actions for admins
permit (
  principal,
  action in
    [Action::"add_reader",
     Action::"add_triager",
     Action::"add_writer",
     Action::"add_maintainer",
     Action::"add_admin"],
  resource
)
when { principal in resource.admins };
//We use the same permissions for org owners, and rely on placing them in the admins group for every repository in the org
//The other option is to duplicate all policies for the org base permissions (with a separate heirarchy for each org)
"#,
            )
            .unwrap()
        }

        #[track_caller]
        fn entities() -> Entities {
            Entities::from_json_value(serde_json::json!(

                [
    {
      "uid": { "__entity": { "type": "User", "id": "alice"} },
      "attrs": {},
      "parents": [{ "__entity": { "type": "UserGroup", "id": "common_knowledge_writers"} }, { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_writers"} } ]
    },
    {
      "uid": { "__entity": { "type": "User", "id": "jane"} },
      "attrs": {},
      "parents": [{ "__entity": { "type": "UserGroup", "id": "common_knowledge_maintainers"} },  { "__entity": { "type": "Team", "id": "team_that_can_read_everything"} }]
    },
    {
        "uid": { "__entity": { "type": "User", "id": "bob"} },
        "attrs": {},
        "parents": []
    },
    {
        "uid": { "__entity": { "type": "Repository", "id": "common_knowledge"} },
        "attrs": {
            "readers" : { "__entity": { "type": "UserGroup", "id": "common_knowledge_readers"} },
            "triagers" : { "__entity": { "type": "UserGroup", "id": "common_knowledge_triagers"} },
            "writers" : { "__entity": { "type": "UserGroup", "id": "common_knowledge_writers"} },
            "maintainers" : { "__entity": { "type": "UserGroup", "id": "common_knowledge_maintainers"} },
            "admins" : { "__entity": { "type": "UserGroup", "id": "common_knowledge_admins"} }
        },
        "parents": []
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "common_knowledge_readers"} },
        "attrs": {
        },
        "parents": [  ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "common_knowledge_triagers"} },
        "attrs": {
        },
        "parents": [ { "__entity": { "type": "UserGroup", "id": "common_knowledge_readers"} } ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "common_knowledge_writers"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "common_knowledge_triagers"}} ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "common_knowledge_maintainers"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "common_knowledge_writers"}} ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "common_knowledge_admins"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "common_knowledge_maintainers"}} ]
    },
    {
        "uid": { "__entity": { "type": "Repository", "id": "secret"} },
        "attrs": {
            "readers" : { "__entity": { "type": "UserGroup", "id": "secret_readers"} },
            "triagers" : { "__entity": { "type": "UserGroup", "id": "secret_triagers"} },
            "writers" : { "__entity": { "type": "UserGroup", "id": "secret_writers"} },
            "maintainers" : { "__entity": { "type": "UserGroup", "id": "secret_maintainers"} },
            "admins" : { "__entity": { "type": "UserGroup", "id": "secret_admins"} }
        },
        "parents": []
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "secret_readers"} },
        "attrs": {
        },
        "parents": [  ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "secret_triagers"} },
        "attrs": {
        },
        "parents": [ { "__entity": { "type": "UserGroup", "id": "secret_readers"} } ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "secret_writers"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "secret_triagers"}} ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "secret_maintainers"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "secret_writers"}} ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "secret_admins"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "secret_maintainers"}} ]
    },
    {
        "uid": { "__entity": { "type": "Repository", "id": "uncommon_knowledge"} },
        "attrs": {
            "readers" : { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_readers"} },
            "triagers" : { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_triagers"} },
            "writers" : { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_writers"} },
            "maintainers" : { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_maintainers"} },
            "admins" : { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_admins"} }
        },
        "parents": []
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_readers"} },
        "attrs": {
        },
        "parents": [  ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_triagers"} },
        "attrs": {
        },
        "parents": [ { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_readers"} } ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_writers"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "uncommon_knowledge_triagers"}} ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_maintainers"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "uncommon_knowledge_writers"}} ]
    },
    {
        "uid": { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_admins"} },
        "attrs": {
        },
        "parents": [ {"__entity": { "type": "UserGroup", "id": "uncommon_knowledge_maintainers"}} ]
    },
    {
        "uid": { "__entity": { "type": "Team", "id": "team_that_can_read_everything"} },
        "attrs": {},
        "parents": [{ "__entity": { "type": "UserGroup", "id": "common_knowledge_readers"} }, { "__entity": { "type": "UserGroup", "id": "secret_readers"} }, { "__entity": { "type": "UserGroup", "id": "uncommon_knowledge_readers"} }]
    },
]
            ), Some(&schema())).unwrap()
        }

        #[test]
        fn query_resource() {
            let schema = schema();
            let request = ResourceQueryRequest::new(
                r#"User::"jane""#.parse().unwrap(),
                r#"Action::"push""#.parse().unwrap(),
                "Repository".parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();
            let policies = policy_set();
            assert_matches!(&policies.query_resource(&request, &entities(), &schema).unwrap().collect_vec(), [uid] => {
                assert_eq!(uid, &r#"Repository::"common_knowledge""#.parse().unwrap());
            });
        }

        #[test]
        fn query_principal() {
            let schema = schema();
            let request = PrincipalQueryRequest::new(
                r"User".parse().unwrap(),
                r#"Action::"pull""#.parse().unwrap(),
                r#"Repository::"secret""#.parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();
            let policies = policy_set();
            assert_matches!(&policies.query_principal(&request, &entities(), &schema).unwrap().collect_vec(), [uid] => {
                assert_eq!(uid, &r#"User::"jane""#.parse().unwrap());
            });
        }

        #[test]
        fn query_action() {
            let schema = schema();
            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"jane""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Repository::"secret""#.parse().unwrap()),
                None,
                schema.clone(),
            )
            .unwrap();

            let policies = policy_set();
            let mut actions: Vec<_> = policies
                .query_action(
                    &request,
                    &PartialEntities::from_concrete(entities(), &schema).unwrap(),
                )
                .unwrap()
                .collect();
            actions.sort_by_key(|(a, _)| *a);
            assert_eq!(
                actions,
                vec![
                    (&r#"Action::"fork""#.parse().unwrap(), Some(Decision::Allow)),
                    (&r#"Action::"pull""#.parse().unwrap(), Some(Decision::Allow)),
                ]
            );
        }

        #[test]
        fn test_is_authorized_vs_is_authorized_batched() {
            use crate::{Authorizer, Request};

            let schema = schema();
            let policies = policy_set();
            let entities = entities();
            let authorizer = Authorizer::new();

            // Create a set of test requests
            let test_requests = vec![
                // Request 1: alice can push to common_knowledge (should be allowed)
                Request::new(
                    r#"User::"alice""#.parse().unwrap(),
                    r#"Action::"push""#.parse().unwrap(),
                    r#"Repository::"common_knowledge""#.parse().unwrap(),
                    Context::empty(),
                    Some(&schema),
                )
                .unwrap(),
                // Request 2: jane can pull from secret (should be allowed)
                Request::new(
                    r#"User::"jane""#.parse().unwrap(),
                    r#"Action::"pull""#.parse().unwrap(),
                    r#"Repository::"secret""#.parse().unwrap(),
                    Context::empty(),
                    Some(&schema),
                )
                .unwrap(),
                // Request 3: bob cannot push to common_knowledge (should be denied)
                Request::new(
                    r#"User::"bob""#.parse().unwrap(),
                    r#"Action::"push""#.parse().unwrap(),
                    r#"Repository::"common_knowledge""#.parse().unwrap(),
                    Context::empty(),
                    Some(&schema),
                )
                .unwrap(),
                // Request 4: alice can fork common_knowledge (should be allowed)
                Request::new(
                    r#"User::"alice""#.parse().unwrap(),
                    r#"Action::"fork""#.parse().unwrap(),
                    r#"Repository::"common_knowledge""#.parse().unwrap(),
                    Context::empty(),
                    Some(&schema),
                )
                .unwrap(),
            ];

            // Test each request with both methods and compare results
            for (i, request) in test_requests.iter().enumerate() {
                // Get result from is_authorized
                let standard_response = authorizer.is_authorized(request, &policies, &entities);

                // Get result from is_authorized_batched (if TPE feature is enabled)
                let mut loader = TestEntityLoader::new(&entities);
                let batched_decision = policies
                    .is_authorized_batched(request, &schema, &mut loader, u32::MAX)
                    .unwrap();

                // Compare decisions - they should be the same
                let standard_decision = standard_response.decision();

                assert_eq!(
                        standard_decision,
                        batched_decision,
                        "Request {}: is_authorized returned {:?} but is_authorized_batched returned {:?}",
                        i + 1,
                        standard_decision,
                        batched_decision
                    );
            }
        }

        #[test]
        fn test_batched_evaluation_error_validation() {
            let schema = schema();
            let policies = PolicySet::from_str(
                    r#"permit(principal, action, resource) when { principal.nonexistent_attr == "value" };"#
                ).unwrap();

            let request = Request::new(
                EntityUid::from_str("User::\"alice\"").unwrap(),
                EntityUid::from_str("Action::\"push\"").unwrap(),
                EntityUid::from_str("Repository::\"repo\"").unwrap(),
                Context::empty(),
                Some(&schema),
            )
            .unwrap();

            let entities = entities();
            let mut loader = TestEntityLoader::new(&entities);
            let result = policies.is_authorized_batched(&request, &schema, &mut loader, 10);

            assert!(matches!(
                result,
                Err(BatchedEvalError::TPE(TpeError::Validation(_)))
            ));
        }

        #[test]
        #[cfg(feature = "partial-eval")]
        fn test_batched_evaluation_error_partial_request() {
            let context_with_unknown = Context::from_pairs([(
                "key".to_string(),
                RestrictedExpression::new_unknown("test_unknown"),
            )])
            .unwrap();

            let request = Request::new(
                EntityUid::from_str("User::\"alice\"").unwrap(),
                EntityUid::from_str("Action::\"view\"").unwrap(),
                EntityUid::from_str("Resource::\"doc\"").unwrap(),
                context_with_unknown,
                None,
            )
            .unwrap();
            let schema = schema();

            let pset = PolicySet::from_str("permit(principal, action, resource);").unwrap();
            let entities = Entities::empty();
            let mut loader = TestEntityLoader::new(&entities);
            let result = pset.is_authorized_batched(&request, &schema, &mut loader, 10);

            assert_matches!(result, Err(BatchedEvalError::PartialRequest(_)));
        }

        #[test]
        fn test_batched_evaluation_error_invalid_entity() {
            // Create an entity loader that returns an invalid entity (wrong attribute type)
            struct InvalidEntityLoader;
            impl crate::EntityLoader for InvalidEntityLoader {
                fn load_entities(
                    &mut self,
                    _uids: &HashSet<EntityUid>,
                ) -> HashMap<EntityUid, Option<crate::Entity>> {
                    let mut result = HashMap::new();
                    let uid = EntityUid::from_strs("Org", "myorg");
                    let entity = crate::Entity::new(
                        uid.clone(),
                        [
                            (
                                "members".to_string(),
                                RestrictedExpression::new_string("not_a_usergroup".to_string()),
                            ),
                            (
                                "owners".to_string(),
                                RestrictedExpression::new_entity_uid(EntityUid::from_strs(
                                    "UserGroup",
                                    "2",
                                )),
                            ),
                        ]
                        .into(),
                        HashSet::new(),
                    )
                    .unwrap();
                    result.insert(uid, Some(entity));
                    result
                }
            }

            let schema = schema();
            let pset = PolicySet::from_str(
                "permit(principal, action, resource) when { Org::\"myorg\".members == UserGroup::\"1\"};",
            )
            .unwrap();

            let request = Request::new(
                r#"User::"alice""#.parse().unwrap(),
                r#"Action::"push""#.parse().unwrap(),
                r#"Repository::"common_knowledge""#.parse().unwrap(),
                Context::empty(),
                Some(&schema),
            )
            .unwrap();

            let mut loader = InvalidEntityLoader;
            let result = pset.is_authorized_batched(&request, &schema, &mut loader, 10);

            assert_matches!(result, Err(BatchedEvalError::Entities(_)));
        }

        #[test]
        #[cfg(feature = "partial-eval")]
        fn test_batched_evaluation_error_partial_entity() {
            // Create an entity loader that returns a partial entity (contains unknowns)
            struct PartialEntityLoader;
            impl crate::EntityLoader for PartialEntityLoader {
                fn load_entities(
                    &mut self,
                    _uids: &HashSet<EntityUid>,
                ) -> HashMap<EntityUid, Option<crate::Entity>> {
                    let mut result = HashMap::new();
                    let uid = EntityUid::from_strs("Org", "myorg");
                    let entity = crate::Entity::new(
                        uid.clone(),
                        [
                            (
                                "members".to_string(),
                                RestrictedExpression::new_unknown("partial_members"),
                            ),
                            (
                                "owners".to_string(),
                                RestrictedExpression::new_entity_uid(EntityUid::from_strs(
                                    "UserGroup",
                                    "2",
                                )),
                            ),
                        ]
                        .into(),
                        HashSet::new(),
                    )
                    .unwrap();
                    result.insert(uid, Some(entity));
                    result
                }
            }

            let schema = schema();
            let pset = PolicySet::from_str(
                "permit(principal, action, resource) when { Org::\"myorg\".members == UserGroup::\"1\"};",
            )
            .unwrap();

            let request = Request::new(
                r#"User::"alice""#.parse().unwrap(),
                r#"Action::"push""#.parse().unwrap(),
                r#"Repository::"common_knowledge""#.parse().unwrap(),
                Context::empty(),
                Some(&schema),
            )
            .unwrap();

            let mut loader = PartialEntityLoader;
            let result = pset.is_authorized_batched(&request, &schema, &mut loader, 10);

            assert_matches!(
                result,
                Err(BatchedEvalError::Entities(
                    cedar_policy_core::tpe::err::EntitiesError::PartialValueToValue(_)
                ))
            );
        }

        #[test]
        fn test_batched_evaluation_error_insufficient_iters() {
            let schema = schema();
            let policies = policy_set();
            let entities = entities();

            let request = Request::new(
                r#"User::"alice""#.parse().unwrap(),
                r#"Action::"push""#.parse().unwrap(),
                r#"Repository::"common_knowledge""#.parse().unwrap(),
                Context::empty(),
                Some(&schema),
            )
            .unwrap();

            let mut loader = TestEntityLoader::new(&entities);
            let result = policies.is_authorized_batched(&request, &schema, &mut loader, 0);

            assert_matches!(result, Err(BatchedEvalError::InsufficientIterations(_)));
        }
    }

    mod trivial {
        use cedar_policy_core::authorizer::Decision;
        use itertools::Itertools;

        use crate::{
            Context, Entities, PartialContext, PartialEntities, PartialEntityUid, PartialRequest,
            PolicyId, PolicySet, PrincipalQueryRequest, ResourceQueryRequest, Schema,
        };
        use std::str::FromStr;

        fn schema() -> Schema {
            Schema::from_str("entity P, R; action A appliesTo { principal: P, resource: R };")
                .unwrap()
        }

        fn entities() -> Entities {
            Entities::from_json_value(
                serde_json::json!([
                    { "uid": { "__entity": { "type": "P", "id": ""} }, "attrs": {}, "parents": [] },
                    { "uid": { "__entity": { "type": "R", "id": ""} }, "attrs": {}, "parents": [] },
                ]),
                None,
            )
            .unwrap()
        }

        #[test]
        fn trivial_permit_tpe() {
            let schema = schema();
            let partial_entities = PartialEntities::from_concrete(entities(), &schema).unwrap();
            let req = PartialRequest::new(
                PartialEntityUid::new("P".parse().unwrap(), None),
                r#"Action::"A""#.parse().unwrap(),
                PartialEntityUid::new("R".parse().unwrap(), None),
                PartialContext::unknown(),
                &schema,
            )
            .unwrap();
            let response = PolicySet::from_str(r"permit(principal, action, resource);")
                .unwrap()
                .tpe(&req, &partial_entities, &schema)
                .unwrap();
            assert_eq!(response.decision(), Some(Decision::Allow));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy0")]
            );
        }

        #[test]
        fn trivial_permit_query_principal() {
            let schema = schema();
            let entities = entities();
            let req = PrincipalQueryRequest::new(
                "P".parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                r#"R::"""#.parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let principals = PolicySet::from_str(r#"permit(principal, action, resource);"#)
                .unwrap()
                .query_principal(&req, &entities, &schema)
                .unwrap()
                .collect_vec();
            assert_eq!(&principals, &[r#"P::"""#.parse().unwrap()]);
        }

        #[test]
        fn trivial_permit_query_resource() {
            let schema = schema();
            let entities = entities();
            let req = ResourceQueryRequest::new(
                r#"P::"""#.parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                "R".parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let resources = PolicySet::from_str(r#"permit(principal, action, resource);"#)
                .unwrap()
                .query_resource(&req, &entities, &schema)
                .unwrap()
                .collect_vec();
            assert_eq!(&resources, &[r#"R::"""#.parse().unwrap()]);
        }

        #[test]
        fn trivial_forbid_tpe() {
            let schema = schema();
            let partial_entities = PartialEntities::from_concrete(entities(), &schema).unwrap();
            let req = PartialRequest::new(
                PartialEntityUid::new("P".parse().unwrap(), None),
                r#"Action::"A""#.parse().unwrap(),
                PartialEntityUid::new("R".parse().unwrap(), None),
                PartialContext::unknown(),
                &schema,
            )
            .unwrap();
            let response = PolicySet::from_str(r#"forbid(principal, action, resource);"#)
                .unwrap()
                .tpe(&req, &partial_entities, &schema)
                .unwrap();
            assert_eq!(response.decision(), Some(Decision::Deny));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy0")]
            );
            assert_eq!(
                response.true_forbids().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy0")]
            );
        }

        #[test]
        fn trivial_forbid_query_principal() {
            let schema = schema();
            let entities = entities();
            let req = PrincipalQueryRequest::new(
                "P".parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                r#"R::"""#.parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let principals = PolicySet::from_str(r#"forbid(principal, action, resource);"#)
                .unwrap()
                .query_principal(&req, &entities, &schema)
                .unwrap()
                .collect_vec();
            assert_eq!(&principals, &[]);
        }

        #[test]
        fn trivial_forbid_query_resource() {
            let schema = schema();
            let entities = entities();
            let req = ResourceQueryRequest::new(
                r#"P::"""#.parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                "R".parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let resources = PolicySet::from_str(r#"forbid(principal, action, resource);"#)
                .unwrap()
                .query_resource(&req, &entities, &schema)
                .unwrap()
                .collect_vec();
            assert_eq!(&resources, &[]);
        }

        #[test]
        fn error_tpe() {
            let schema = schema();
            let partial_entities = PartialEntities::from_concrete(entities(), &schema).unwrap();
            let req = PartialRequest::new(
                PartialEntityUid::new("P".parse().unwrap(), None),
                r#"Action::"A""#.parse().unwrap(),
                PartialEntityUid::new("R".parse().unwrap(), None),
                PartialContext::unknown(),
                &schema,
            )
            .unwrap();
            let response = PolicySet::from_str(&format!(
                r#"permit(principal, action, resource) when {{ ({} + 1) == 0 || true }};"#,
                i64::MAX
            ))
            .unwrap()
            .tpe(&req, &partial_entities, &schema)
            .unwrap();
            assert_eq!(response.decision(), Some(Decision::Deny));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                Vec::<&PolicyId>::new()
            );
        }

        #[test]
        fn error_query_principal() {
            let schema = schema();
            let entities = entities();
            let req = PrincipalQueryRequest::new(
                "P".parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                r#"R::"""#.parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let principals = PolicySet::from_str(&format!(
                r#"permit(principal, action, resource) when {{ ({} + 1) == 0 || true }};"#,
                i64::MAX
            ))
            .unwrap()
            .query_principal(&req, &entities, &schema)
            .unwrap()
            .collect_vec();
            assert_eq!(&principals, &[]);
        }

        #[test]
        fn error_query_resource() {
            let schema = schema();
            let entities = entities();
            let req = ResourceQueryRequest::new(
                r#"P::"""#.parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                "R".parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let resources = PolicySet::from_str(&format!(
                r#"permit(principal, action, resource) when {{ ({} + 1) == 0 || true }};"#,
                i64::MAX
            ))
            .unwrap()
            .query_resource(&req, &entities, &schema)
            .unwrap()
            .collect_vec();
            assert_eq!(&resources, &[]);
        }

        #[test]
        fn empty_tpe() {
            let schema = schema();
            let partial_entities = PartialEntities::from_concrete(entities(), &schema).unwrap();
            let req = PartialRequest::new(
                PartialEntityUid::new("P".parse().unwrap(), None),
                r#"Action::"A""#.parse().unwrap(),
                PartialEntityUid::new("R".parse().unwrap(), None),
                PartialContext::unknown(),
                &schema,
            )
            .unwrap();
            let response = PolicySet::from_str(r#""#)
                .unwrap()
                .tpe(&req, &partial_entities, &schema)
                .unwrap();
            assert_eq!(response.decision(), Some(Decision::Deny));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                Vec::<&PolicyId>::new()
            );
        }

        #[test]
        fn empty_query_principal() {
            let schema = schema();
            let entities = entities();
            let req = PrincipalQueryRequest::new(
                "P".parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                r#"R::"""#.parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let principals = PolicySet::from_str(r#""#)
                .unwrap()
                .query_principal(&req, &entities, &schema)
                .unwrap()
                .collect_vec();
            assert_eq!(&principals, &[]);
        }

        #[test]
        fn empty_query_resource() {
            let schema = schema();
            let entities = entities();
            let req = ResourceQueryRequest::new(
                r#"P::"""#.parse().unwrap(),
                r#"Action::"A""#.parse().unwrap(),
                "R".parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();

            let resources = PolicySet::from_str(r#""#)
                .unwrap()
                .query_resource(&req, &entities, &schema)
                .unwrap()
                .collect_vec();
            assert_eq!(&resources, &[]);
        }
    }

    // Regression test for #2743: residuals must re-parse for IPv4-mapped IPv6 addresses.
    mod ipv4_mapped_ipv6 {
        use std::str::FromStr;

        use cedar_policy_core::authorizer::Decision;

        use crate::{
            Context, Entities, PartialContext, PartialEntities, PartialEntityUid, PartialRequest,
            PolicySet, Request, Schema,
        };

        #[test]
        fn reauthorize_matches_is_authorized() {
            let schema = Schema::from_str(
                "entity User { addr: ipaddr }; entity Host { addr: ipaddr };
                 action view appliesTo { principal: User, resource: Host };",
            )
            .unwrap();
            let policies = PolicySet::from_str(
                "permit(principal, action, resource);
                 forbid(principal, action, resource) when { resource.addr == principal.addr };",
            )
            .unwrap();
            let entity_json = |ty: &str, id: &str| {
                serde_json::json!({
                    "uid": { "type": ty, "id": id },
                    "attrs": { "addr": { "__extn": { "fn": "ip", "arg": "::ffff:ff00:1" } } },
                    "parents": []
                })
            };
            let alice = entity_json("User", "alice");
            let entities = Entities::from_json_value(
                serde_json::json!([alice.clone(), entity_json("Host", "h")]),
                Some(&schema),
            )
            .unwrap();
            let known =
                PartialEntities::from_json_value(serde_json::json!([alice]), &schema).unwrap();
            let request = Request::new(
                r#"User::"alice""#.parse().unwrap(),
                r#"Action::"view""#.parse().unwrap(),
                r#"Host::"h""#.parse().unwrap(),
                Context::empty(),
                Some(&schema),
            )
            .unwrap();
            let partial_request = PartialRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                r#"Action::"view""#.parse().unwrap(),
                PartialEntityUid::new("Host".parse().unwrap(), None),
                PartialContext::unknown(),
                &schema,
            )
            .unwrap();

            let response = policies.tpe(&partial_request, &known, &schema).unwrap();
            let res = response.reauthorize(&request, &entities).unwrap();
            assert_eq!(res.decision(), Decision::Deny);
            assert_eq!(res.diagnostics().errors().count(), 0);
        }
    }

    mod response_iterators {
        use std::str::FromStr;

        use cedar_policy_core::authorizer::Decision;

        use crate::{
            PartialContext, PartialEntities, PartialEntityUid, PartialRequest, PolicyId, PolicySet,
            Schema,
        };

        #[test]
        fn all_policy_categories() {
            let schema = Schema::from_str(
                "entity P, R; action A appliesTo { principal: P, resource: R, context: { flag: Bool } };",
            )
            .unwrap();
            let req = PartialRequest::new(
                PartialEntityUid::new("P".parse().unwrap(), None),
                r#"Action::"A""#.parse().unwrap(),
                PartialEntityUid::new("R".parse().unwrap(), None),
                PartialContext::unknown(),
                &schema,
            )
            .unwrap();

            let policies = PolicySet::from_str(&format!(
                r#"
                permit(principal, action, resource);
                permit(principal, action, resource) when {{ false }};
                permit(principal, action, resource) when {{ ({} + 1) == 0 || true }};
                permit(principal, action, resource) when {{ context.flag }};
                forbid(principal, action, resource);
                forbid(principal, action, resource) when {{ false }};
                forbid(principal, action, resource) when {{ ({} + 1) == 0 || true }};
                forbid(principal, action, resource) when {{ context.flag }};
                "#,
                i64::MAX,
                i64::MAX
            ))
            .unwrap();

            let entities = PartialEntities::empty();
            let response = policies.tpe(&req, &entities, &schema).unwrap();

            assert_eq!(response.decision(), Some(Decision::Deny));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy4")]
            );

            assert_eq!(
                response.true_permits().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy0")]
            );
            assert_eq!(
                response.false_permits().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy1")]
            );
            assert_eq!(
                response.error_permits().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy2")]
            );
            assert_eq!(
                response.residual_permits().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy3")]
            );
            assert_eq!(
                response.true_forbids().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy4")]
            );
            assert_eq!(
                response.false_forbids().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy5")]
            );
            assert_eq!(
                response.error_forbids().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy6")]
            );
            assert_eq!(
                response.residual_forbids().collect::<Vec<_>>(),
                vec![&PolicyId::new("policy7")]
            );
        }
    }

    mod query_action {
        use cedar_policy_core::authorizer::Decision;

        use crate::{
            ActionQueryRequest, Context, PartialEntities, PartialEntityUid, PolicySet, Schema,
        };
        use similar_asserts::assert_eq;
        use std::str::FromStr;

        #[test]
        fn test() {
            let policies = PolicySet::from_str(
                r#"
            // Edit might be alowed, depending on context
            permit(principal, action == Action::"edit", resource)
            when {
                context.ip.isInRange(resource.allowed_edit_range)
            };

            // We pass a concrete resource, so we know this will be allowed
            permit(principal, action == Action::"view", resource)
            when {
                resource.public
            };

            // never allowed for any request
            forbid(principal, action == Action::"delete", resource);

            // allowed for this action, but it doesn't apply to the request types
            permit(principal, action == Action::"not_on_photo", resource);
        "#,
            )
            .unwrap();
            let schema = Schema::from_str(
                "
            entity User, Other;
            entity Photo {
              public: Bool,
              allowed_edit_range: ipaddr,
            };
            action view, edit, delete appliesTo {
              principal: User,
              resource: Photo,
              context: {
                ip: ipaddr,
              }
            };
            action not_on_photo appliesTo {
                principal: User,
                resource: Other
            };
        ",
            )
            .unwrap();
            let entities = PartialEntities::from_json_value(
                serde_json::json!([
                    {
                        "uid": { "__entity": { "type": "Photo", "id": "vacation.jpg"} },
                        "attrs": {
                            "public": true,
                            "allowed_edit_range": "192.0.2.0/24"
                        },
                        "parents": []
                    },
                ]),
                &schema,
            )
            .unwrap();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let mut actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            actions.sort_by_key(|(a, _)| *a);
            assert_eq!(
                actions,
                vec![
                    (&r#"Action::"edit""#.parse().unwrap(), None),
                    (&r#"Action::"view""#.parse().unwrap(), Some(Decision::Allow)),
                ]
            )
        }

        #[test]
        fn permitted_action() {
            let policies = PolicySet::from_str("permit(principal, action, resource);").unwrap();
            let schema = Schema::from_str(
                "entity User, Photo; action view appliesTo { principal: User, resource: Photo};",
            )
            .unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(
                actions,
                vec![(&r#"Action::"view""#.parse().unwrap(), Some(Decision::Allow))]
            );
        }

        #[test]
        fn maybe_permitted_action() {
            let policies = PolicySet::from_str(
                "permit(principal, action, resource) when { context.should_allow };",
            )
            .unwrap();
            let schema = Schema::from_str(
                "entity User, Photo; action view appliesTo { principal: User, resource: Photo, context: {should_allow: Bool}};",
            )
            .unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(actions, vec![(&r#"Action::"view""#.parse().unwrap(), None)]);
        }

        #[test]
        fn forbidden_action() {
            let policies = PolicySet::from_str("forbid(principal, action, resource);").unwrap();
            let schema = Schema::from_str(
                "entity User, Photo; action view appliesTo { principal: User, resource: Photo};",
            )
            .unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(actions, Vec::new(),);
        }

        #[test]
        fn invalid_permitted_action() {
            let policies = PolicySet::from_str("permit(principal, action, resource);").unwrap();
            let schema = Schema::from_str("entity User, Photo, Other; action view appliesTo { principal: User, resource: Other};").unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(actions, Vec::new());
        }

        #[test]
        fn invalid_context_permitted_action() {
            let policies = PolicySet::from_str("permit(principal, action, resource);").unwrap();
            let schema = Schema::from_str("entity User, Photo; action view appliesTo { principal: User, resource: Photo, context: {a: Long}};").unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                Some(Context::empty()),
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(actions, Vec::new());
        }

        #[test]
        fn no_actions_in_schema() {
            let policies = PolicySet::from_str("permit(principal, action, resource);").unwrap();
            let schema = Schema::from_str("entity User, Photo;").unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(actions, Vec::new());
        }

        #[test]
        fn permitted_action_error_permit() {
            let policies = PolicySet::from_str(&format!("permit(principal, action, resource);permit(principal, action, resource) when {{ {} + 1 == 0 || true }};", i64::MAX)).unwrap();
            let schema = Schema::from_str(
                "entity User, Photo; action view appliesTo { principal: User, resource: Photo};",
            )
            .unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(
                actions,
                vec![(&r#"Action::"view""#.parse().unwrap(), Some(Decision::Allow))]
            );
        }

        #[test]
        fn permitted_action_error_forbid() {
            let policies = PolicySet::from_str(&format!("permit(principal, action, resource);forbid(principal, action, resource) when {{ {} + 1 == 0 || true }};", i64::MAX)).unwrap();
            let schema = Schema::from_str(
                "entity User, Photo; action view appliesTo { principal: User, resource: Photo};",
            )
            .unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(
                actions,
                vec![(&r#"Action::"view""#.parse().unwrap(), Some(Decision::Allow))]
            );
        }

        #[test]
        fn forbidden_action_error_permit() {
            let policies = PolicySet::from_str(&format!(
                "permit(principal, action, resource) when {{ {} + 1 == 0 || true }};",
                i64::MAX
            ))
            .unwrap();
            let schema = Schema::from_str(
                "entity User, Photo; action view appliesTo { principal: User, resource: Photo};",
            )
            .unwrap();
            let entities = PartialEntities::empty();

            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                PartialEntityUid::from_concrete(r#"Photo::"vacation.jpg""#.parse().unwrap()),
                None,
                schema,
            )
            .unwrap();

            let actions: Vec<_> = policies
                .query_action(&request, &entities)
                .unwrap()
                .collect();
            assert_eq!(actions, Vec::new(),);
        }
    }

    /// TPE produces `Residual::Error` when a concrete entity lacks an accessed
    /// attribute. The residual policy should be convertible to PST via
    /// `Policy::to_pst()`, with the error node represented as
    /// `pst::Expr::ResidualError`.
    #[test]
    fn residual_error_to_pst_and_json() {
        use cedar_policy_core::pst;
        use std::str::FromStr;

        let (schema, _) = crate::Schema::from_cedarschema_str(
            r#"
            entity User = { name: String };
            entity Account = { name: String, assignedTo?: User };
            action RevealCredentials appliesTo {
                principal: [User],
                resource: [Account],
                context: { flag: Bool },
            };
            "#,
        )
        .unwrap();

        let policies = crate::PolicySet::from_str(
            r#"
            permit(
                principal is User,
                action == Action::"RevealCredentials",
                resource is Account
            ) when {
                context.flag &&
                resource has assignedTo &&
                resource.assignedTo == principal
            };
            "#,
        )
        .unwrap();

        // Account without assignedTo — TPE will produce an error node for
        // `resource.assignedTo`
        let entities = crate::Entities::from_json_value(
            serde_json::json!([
                {
                    "uid": { "type": "User", "id": "u1" },
                    "attrs": { "name": "alice" },
                    "parents": []
                },
                {
                    "uid": { "type": "Account", "id": "a1" },
                    "attrs": { "name": "shared" },
                    "parents": []
                }
            ]),
            Some(&schema),
        )
        .unwrap();

        let partial_entities = crate::PartialEntities::from_concrete(entities, &schema).unwrap();

        // Context is unknown — forces a residual on `context has flag`
        let request = crate::PartialRequest::new(
            crate::PartialEntityUid::from_concrete(r#"User::"u1""#.parse().unwrap()),
            r#"Action::"RevealCredentials""#.parse().unwrap(),
            crate::PartialEntityUid::from_concrete(r#"Account::"a1""#.parse().unwrap()),
            crate::PartialContext::unknown(),
            &schema,
        )
        .unwrap();

        let response = policies
            .tpe(&request, &partial_entities, &schema)
            .expect("tpe should succeed");
        // There should be exactly one nontrivial residual
        let residual_policies: Vec<_> = response.residual_policies().collect();
        assert_eq!(
            residual_policies.len(),
            1,
            "decision={:?}, all residuals: {:?}",
            response.decision(),
            response
                .residual_policies()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
        );

        let policy = &residual_policies[0];

        // We can serialize a policy with residual error to json
        let json_res = policy.to_json();
        assert!(json_res.is_ok());
        assert!(json_res.unwrap().to_string().contains(r#"{"error":[]}"#));

        // We can also convert it to PST
        let pst_policy = policy.to_pst().expect("to_pst should succeed");
        let clauses = pst_policy.body().clauses();
        assert_eq!(clauses.len(), 1);

        let expr = match &clauses[0] {
            pst::Clause::When(e) => e,
            pst::Clause::Unless(_) => panic!("expected when clause"),
        };

        // The expression should contain a ResidualError node (from
        // `resource.assignedTo` on an entity without that attribute)
        assert!(
            expr.has_error(),
            "residual expression should contain an error node"
        );
    }

    mod template_links {
        use std::{collections::HashMap, str::FromStr};

        use crate::{
            pst, Decision, EntityUid, PartialContext, PartialEntities, PartialEntityUid,
            PartialRequest, Policy, PolicyId, PolicySet, Schema, SlotId, Template,
        };

        fn schema() -> Schema {
            Schema::from_str(
                "entity User { age: Long }; entity Photo; action view appliesTo { principal: User, resource: Photo};",
            )
            .unwrap()
        }

        fn template_policy_set() -> PolicySet {
            let mut policies = PolicySet::new();
            let template = Template::parse(
                Some(PolicyId::new("t0").clone()),
                "permit(principal == ?principal, action, resource);",
            )
            .unwrap();
            policies.add_template(template).unwrap();
            let template = Template::parse(
                Some(PolicyId::new("t1").clone()),
                "permit(principal, action, resource == ?resource);",
            )
            .unwrap();
            policies.add_template(template).unwrap();
            policies
        }

        fn partial_req() -> PartialRequest {
            PartialRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                r#"Action::"view""#.parse().unwrap(),
                PartialEntityUid::new("Photo".parse().unwrap(), None),
                PartialContext::unknown(),
                &schema(),
            )
            .unwrap()
        }

        #[test]
        fn concrete_allow() {
            let schema = schema();
            let mut policies = template_policy_set();
            policies
                .link(
                    PolicyId::new("t0"),
                    PolicyId::new("l"),
                    HashMap::from([(
                        SlotId::principal(),
                        EntityUid::from_str(r#"User::"alice""#).unwrap(),
                    )]),
                )
                .unwrap();

            let request = partial_req();
            let es = PartialEntities::empty();
            let response = policies.tpe(&request, &es, &schema).unwrap();

            assert_eq!(response.decision(), Some(Decision::Allow));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                vec![&PolicyId::new("l")]
            );
            assert_eq!(
                response.true_permits().collect::<Vec<_>>(),
                vec![&PolicyId::new("l")]
            );
        }

        #[test]
        fn templates_no_links_deny() {
            let schema = schema();
            let policies = template_policy_set();

            let request = partial_req();
            let es = PartialEntities::empty();
            let response = policies.tpe(&request, &es, &schema).unwrap();

            assert_eq!(response.decision(), Some(Decision::Deny));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                Vec::<&PolicyId>::new()
            );
        }

        #[test]
        fn concrete_deny() {
            let schema = schema();
            let mut policies = template_policy_set();
            policies
                .link(
                    PolicyId::new("t0"),
                    PolicyId::new("l"),
                    HashMap::from([(
                        SlotId::principal(),
                        EntityUid::from_str(r#"User::"bob""#).unwrap(),
                    )]),
                )
                .unwrap();

            let request = partial_req();
            let es = PartialEntities::empty();
            let response = policies.tpe(&request, &es, &schema).unwrap();

            assert_eq!(response.decision(), Some(Decision::Deny));
            assert_eq!(
                response.reason().unwrap().collect::<Vec<_>>(),
                Vec::<&PolicyId>::new()
            );
        }

        #[test]
        fn residual() {
            let schema = schema();
            let mut policies = template_policy_set();
            policies
                .link(
                    PolicyId::new("t1"),
                    PolicyId::new("l"),
                    HashMap::from([(
                        SlotId::resource(),
                        EntityUid::from_str(r#"Photo::"p""#).unwrap(),
                    )]),
                )
                .unwrap();

            let request = partial_req();
            let es = PartialEntities::empty();
            let response = policies.tpe(&request, &es, &schema).unwrap();

            let expected: pst::Policy = Policy::parse(
                Some(PolicyId::new("l")),
                r#"permit(principal, action, resource) when { resource == Photo::"p" };"#,
            )
            .unwrap()
            .to_pst()
            .unwrap();

            let residuals: Vec<_> = response.residual_policies().collect();
            assert_eq!(residuals[0].to_pst().unwrap().body(), expected.body());
            assert_eq!(response.decision(), None);
            assert!(response.reason().is_none());
            assert_eq!(residuals.len(), 1);
        }
    }

    /// The permission queries refuse a schema that still declares some names
    /// `external` (RFC 116).
    mod incomplete_schema {
        use cool_asserts::assert_matches;

        use crate::{
            tpe_err::TpeError, ActionQueryRequest, Context, Entities, EntityUid, PartialEntities,
            PartialEntityUid, PermissionQueryError, PolicySet, PrincipalQueryRequest,
            ResourceQueryRequest, Schema,
        };
        use std::str::FromStr;

        fn schema() -> Schema {
            Schema::from_str(
                "
            external entity Ext;
            entity User, Photo;
            external action audit;
            action view appliesTo { principal: User, resource: Photo };
            ",
            )
            .unwrap()
        }

        #[test]
        fn query_resource_and_principal() {
            let schema = schema();
            let policies = PolicySet::new();
            let view = EntityUid::from_str(r#"Action::"view""#).unwrap();

            let request = ResourceQueryRequest::new(
                EntityUid::from_str(r#"User::"alice""#).unwrap(),
                view.clone(),
                "Photo".parse().unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();
            assert_matches!(
                policies
                    .query_resource(&request, &Entities::empty(), &schema)
                    .err(),
                Some(PermissionQueryError::TPE(TpeError::IncompleteSchema(_)))
            );

            let request = PrincipalQueryRequest::new(
                "User".parse().unwrap(),
                view,
                EntityUid::from_str(r#"Photo::"p""#).unwrap(),
                Context::empty(),
                &schema,
            )
            .unwrap();
            assert_matches!(
                policies
                    .query_principal(&request, &Entities::empty(), &schema)
                    .err(),
                Some(PermissionQueryError::TPE(TpeError::IncompleteSchema(_)))
            );
        }

        /// `query_action` reaches `tpe` only through an action that applies to
        /// the request, and no action applies to `Ext`.
        #[test]
        fn query_action_with_no_applicable_action() {
            let schema = schema();
            let request = ActionQueryRequest::new(
                PartialEntityUid::from_concrete(EntityUid::from_str(r#"Ext::"e""#).unwrap()),
                PartialEntityUid::from_concrete(EntityUid::from_str(r#"Ext::"e""#).unwrap()),
                None,
                schema.clone(),
            )
            .unwrap();
            let entities = PartialEntities::from_concrete(Entities::empty(), &schema).unwrap();
            assert_matches!(
                PolicySet::new().query_action(&request, &entities).err(),
                Some(PermissionQueryError::TPE(TpeError::IncompleteSchema(_)))
            );
        }
    }

    /// TPE decides `hasTag` on a tag a concrete entity lacks, agreeing with reauthorization and
    /// with concrete authorization.
    #[test]
    fn concrete_tags_decide_has_tag() {
        use crate::{
            Authorizer, Decision, Entities, EntityUid, PartialContext, PartialEntities, PolicySet,
            Request,
        };
        let schema: Schema = "entity User tags String; entity Doc; \
            action read appliesTo { principal: User, resource: Doc };"
            .parse()
            .unwrap();
        let entities = Entities::from_json_value(
            serde_json::json!([
                { "uid": {"type":"User","id":"alice"}, "attrs": {}, "parents": [], "tags": {"t": "x"} },
                { "uid": {"type":"Doc","id":"d"}, "attrs": {}, "parents": [] },
            ]),
            Some(&schema),
        )
        .unwrap();
        let policies: PolicySet =
            r#"permit(principal, action, resource) when { principal.hasTag("admin") };"#
                .parse()
                .unwrap();
        let read: EntityUid = r#"Action::"read""#.parse().unwrap();
        let request = PartialRequest::new(
            PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
            read.clone(),
            PartialEntityUid::new("Doc".parse().unwrap(), None),
            PartialContext::from_concrete(&Context::empty(), &read, &schema).unwrap(),
            &schema,
        )
        .unwrap();
        let partial = PartialEntities::from_concrete(entities.clone(), &schema).unwrap();
        let response = policies.tpe(&request, &partial, &schema).unwrap();
        assert_eq!(response.decision(), Some(Decision::Deny));

        let concrete = Request::new(
            r#"User::"alice""#.parse().unwrap(),
            r#"Action::"read""#.parse().unwrap(),
            r#"Doc::"d""#.parse().unwrap(),
            Context::empty(),
            Some(&schema),
        )
        .unwrap();
        assert_eq!(
            response
                .reauthorize(&concrete, &entities)
                .unwrap()
                .decision(),
            Decision::Deny
        );
        assert_eq!(
            Authorizer::new()
                .is_authorized(&concrete, &policies, &entities)
                .decision(),
            Decision::Deny
        );
    }

    /// Partial attribute and context information, given in JSON (with `partial` markers) or
    /// through the builder API.
    mod partial_attributes {
        use crate::{
            Decision, EntityUid, PartialAttribute, PartialContext, PartialEntities, PartialEntity,
            PartialEntityError, PartialEntityUid, PartialRecord, PartialRequest, PolicySet,
            RestrictedExpression, Schema,
        };
        use cedar_policy_core::entities::conformance::err::EntitySchemaConformanceError;
        use cedar_policy_core::tpe::err::{EntitiesError, EntityValidationError};
        use cool_asserts::assert_matches;
        use rstest::rstest;
        use serde_json::json;
        use std::str::FromStr;

        #[track_caller]
        fn schema() -> Schema {
            Schema::from_str(
                r"entity User { name: String, nickname?: String, meta: { level: Long, note?: String } };
                   entity Doc;
                   entity E { s?: String };
                   action read appliesTo { principal: User, resource: Doc, context: { mfa?: Bool } };",
            )
            .unwrap()
        }

        #[track_caller]
        fn action() -> EntityUid {
            r#"Action::"read""#.parse().unwrap()
        }

        /// The decision of `permit(principal, action, resource) when { <cond> };` for
        /// `User::"alice"` reading an unknown `Doc`
        #[track_caller]
        fn decide(
            entities: &PartialEntities,
            context: PartialContext,
            cond: &str,
        ) -> Option<Decision> {
            let schema = schema();
            let req = PartialRequest::new(
                PartialEntityUid::from_concrete(r#"User::"alice""#.parse().unwrap()),
                action(),
                PartialEntityUid::new("Doc".parse().unwrap(), None),
                context,
                &schema,
            )
            .unwrap();
            let policies = PolicySet::from_str(&format!(
                "permit(principal, action, resource) when {{ {cond} }};"
            ))
            .unwrap();
            policies.tpe(&req, entities, &schema).unwrap().decision()
        }

        fn marker(state: &str) -> serde_json::Value {
            json!({ "__extn": { "fn": "partial", "arg": state } })
        }

        /// `User::"alice"` from JSON, with `attrs` in addition to her `name`
        #[track_caller]
        fn alice(attrs: serde_json::Value) -> PartialEntities {
            let serde_json::Value::Object(attrs) = attrs else {
                panic!("expected an object of attributes, got {attrs}")
            };
            let mut all_attrs = serde_json::Map::from_iter([("name".into(), json!("Alice"))]);
            all_attrs.extend(attrs);
            let json = json!([{
                "uid": { "type": "User", "id": "alice" },
                "attrs": all_attrs,
                "parents": [],
            }]);
            PartialEntities::from_json_value(json, &schema()).unwrap()
        }

        #[rstest]
        #[case::absent(json!({ "nickname": marker("absent") }), Some(Decision::Deny))]
        #[case::present(json!({ "nickname": marker("present") }), Some(Decision::Allow))]
        #[case::unstated(json!({}), None)]
        fn has_entity_attr(#[case] attrs: serde_json::Value, #[case] expected: Option<Decision>) {
            assert_eq!(
                decide(
                    &alice(attrs),
                    PartialContext::unknown(),
                    "principal has nickname"
                ),
                expected
            );
        }

        #[rstest]
        #[case::absent(json!({ "mfa": marker("absent") }), Some(Decision::Deny))]
        #[case::present(json!({ "mfa": marker("present") }), Some(Decision::Allow))]
        #[case::unstated(json!({}), None)]
        fn has_context_attr(
            #[case] context: serde_json::Value,
            #[case] expected: Option<Decision>,
        ) {
            let context = PartialContext::from_json_value(context, &action(), &schema()).unwrap();
            assert_eq!(
                decide(&PartialEntities::empty(), context, "context has mfa"),
                expected
            );
        }

        /// Marking an optional attribute absent decides `has` for an entity that is not part of
        /// the request, where leaving it out leaves `has` residual.
        #[rstest]
        #[case::absent(json!({ "s": marker("absent") }), Some(Decision::Deny))]
        #[case::omitted(json!({}), None)]
        fn absent_marker_decides_has(
            #[case] attrs: serde_json::Value,
            #[case] expected: Option<Decision>,
        ) {
            let entities = PartialEntities::from_json_value(
                json!([{ "uid": { "type": "E", "id": "3" }, "attrs": attrs, "parents": [] }]),
                &schema(),
            )
            .unwrap();
            assert_eq!(
                decide(&entities, PartialContext::unknown(), r#"E::"3" has s"#),
                expected
            );
        }

        #[track_caller]
        fn alice_entity(attrs: PartialRecord) -> Result<PartialEntity, PartialEntityError> {
            PartialEntity::new(
                r#"User::"alice""#.parse().unwrap(),
                attrs,
                None,
                PartialRecord::unknown(),
                &schema(),
            )
        }

        #[rstest]
        #[case::known_field("principal.meta.level == 5", Decision::Allow)]
        #[case::absent_field("principal.meta has note", Decision::Deny)]
        fn nested_record_field(#[case] cond: &str, #[case] expected: Decision) {
            let alice = alice_entity(PartialRecord::new([(
                "meta",
                PartialAttribute::Record(PartialRecord::new([
                    ("level", RestrictedExpression::new_long(5).into()),
                    ("note", PartialAttribute::Absent),
                ])),
            )]))
            .unwrap();
            let entities = PartialEntities::from_partial_entities([alice], &schema()).unwrap();
            assert_eq!(
                decide(&entities, PartialContext::unknown(), cond),
                Some(expected)
            );
        }

        #[test]
        fn absent_required_attr_is_rejected() {
            assert_matches!(
                alice_entity(PartialRecord::new([("name", PartialAttribute::Absent)])),
                Err(PartialEntityError::Entities(EntitiesError::Validation(
                    EntityValidationError::Concrete(
                        EntitySchemaConformanceError::MissingRequiredEntityAttr(_)
                    )
                )))
            );
        }

        #[test]
        fn partial_context_from_builder() {
            let context = PartialContext::from_partial_record(PartialRecord::new([(
                "mfa",
                PartialAttribute::Absent,
            )]))
            .unwrap();
            assert_matches!(
                decide(&PartialEntities::empty(), context, "context has mfa"),
                Some(Decision::Deny)
            );
        }

        /// A concrete context's omitted attributes are absent for the request's action.
        #[test]
        fn concrete_context_omitted_attr_is_absent() {
            assert_eq!(
                decide(
                    &PartialEntities::empty(),
                    PartialContext::from_concrete(&crate::Context::empty(), &action(), &schema())
                        .unwrap(),
                    "context has mfa"
                ),
                Some(Decision::Deny)
            );
        }

        #[test]
        fn context_to_json() {
            assert_eq!(
                PartialContext::unknown()
                    .to_json_value(&action(), &schema())
                    .unwrap(),
                json!({})
            );

            let concrete =
                PartialContext::from_concrete(&crate::Context::empty(), &action(), &schema())
                    .unwrap();
            insta::assert_snapshot!(concrete.to_json_value(&action(), &schema()).unwrap(), @r#"{"mfa":{"__extn":{"fn":"partial","arg":"absent"}}}"#);

            let context = PartialContext::from_json_value(
                json!({ "mfa": marker("absent") }),
                &action(),
                &schema(),
            )
            .unwrap();
            let written = context.to_json_value(&action(), &schema()).unwrap();
            insta::assert_snapshot!(written, @r#"{"mfa":{"__extn":{"fn":"partial","arg":"absent"}}}"#);
            assert_eq!(
                PartialContext::from_json_value(written, &action(), &schema()).unwrap(),
                context
            );
        }
    }
}
