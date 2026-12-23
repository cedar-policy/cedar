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

#![allow(clippy::use_self, reason = "readability")]

use super::ast::ProtobufConversionError;
use super::models;
use super::policy::{decode_annotations, encode_annotations};
use crate::api;
use cedar_policy_core::tpe::residual::{Residual, ResidualKind};
use cedar_policy_core::validator::types;
use cedar_policy_core::{ast, extensions::Extensions};
use models::residual::ResidualKind as Kind;
use std::collections::BTreeMap;
use std::sync::Arc;

impl TryFrom<&Residual> for models::Residual {
    type Error = ProtobufConversionError;
    fn try_from(v: &Residual) -> Result<Self, ProtobufConversionError> {
        use models::residual as msg;
        let one = |r: &Residual| Ok::<_, ProtobufConversionError>(Some(Box::new(r.try_into()?)));
        let list = |rs: &[Residual]| {
            rs.iter()
                .map(models::Residual::try_from)
                .collect::<Result<Vec<_>, _>>()
        };
        let residual_kind = match v {
            Residual::Concrete { value, .. } => Kind::Val(models::Expr::from(value)),
            Residual::Error(_) => Kind::Error(msg::Error::Unit.into()),
            Residual::Partial { kind, .. } => match kind {
                ResidualKind::Var(var) => Kind::Var(models::expr::Var::from(var).into()),
                ResidualKind::If {
                    test_expr,
                    then_expr,
                    else_expr,
                } => Kind::If(Box::new(msg::If {
                    test_expr: one(test_expr)?,
                    then_expr: one(then_expr)?,
                    else_expr: one(else_expr)?,
                })),
                ResidualKind::And { left, right } => Kind::And(Box::new(msg::And {
                    left: one(left)?,
                    right: one(right)?,
                })),
                ResidualKind::Or { left, right } => Kind::Or(Box::new(msg::Or {
                    left: one(left)?,
                    right: one(right)?,
                })),
                ResidualKind::UnaryApp { op, arg } => Kind::UApp(Box::new(msg::UnaryApp {
                    op: models::expr::unary_app::Op::from(op).into(),
                    expr: one(arg)?,
                })),
                ResidualKind::BinaryApp { op, arg1, arg2 } => {
                    Kind::BApp(Box::new(msg::BinaryApp {
                        op: models::expr::binary_app::Op::from(op).into(),
                        left: one(arg1)?,
                        right: one(arg2)?,
                    }))
                }
                ResidualKind::ExtensionFunctionApp { fn_name, args } => {
                    Kind::ExtApp(msg::ExtensionFunctionApp {
                        fn_name: Some(models::Name::from(fn_name)),
                        args: list(args)?,
                    })
                }
                ResidualKind::GetAttr { expr, attr } => Kind::GetAttr(Box::new(msg::GetAttr {
                    expr: one(expr)?,
                    attr: attr.to_string(),
                })),
                ResidualKind::HasAttr { expr, attr } => Kind::HasAttr(Box::new(msg::HasAttr {
                    expr: one(expr)?,
                    attr: attr.to_string(),
                })),
                ResidualKind::ExtHasAttr { expr, attrs } => {
                    Kind::ExtHasAttr(Box::new(msg::ExtHasAttr {
                        expr: one(expr)?,
                        attrs: attrs.iter().map(ToString::to_string).collect(),
                    }))
                }
                ResidualKind::Like { expr, pattern } => Kind::Like(Box::new(msg::Like {
                    expr: one(expr)?,
                    pattern: pattern
                        .iter()
                        .map(models::expr::like::PatternElem::from)
                        .collect(),
                })),
                ResidualKind::Is { expr, entity_type } => Kind::Is(Box::new(msg::Is {
                    expr: one(expr)?,
                    entity_type: Some(models::Name::from(entity_type)),
                })),
                ResidualKind::Set(elements) => Kind::Set(msg::Set {
                    elements: list(elements)?,
                }),
                ResidualKind::Record(attrs) => Kind::Record(msg::Record {
                    items: attrs
                        .iter()
                        .map(|(k, r)| Ok((k.to_string(), models::Residual::try_from(r)?)))
                        .collect::<Result<_, ProtobufConversionError>>()?,
                }),
            },
        };
        Ok(models::Residual {
            ty: Some(super::validator::try_encode_type(v.ty())?),
            residual_kind: Some(residual_kind),
        })
    }
}

fn operand(
    r: Option<Box<models::Residual>>,
    field: &str,
) -> Result<Arc<Residual>, ProtobufConversionError> {
    Ok(Arc::new(Residual::try_from(*r.ok_or_else(|| {
        ProtobufConversionError::missing(field)
    })?)?))
}

fn operand_list(rs: Vec<models::Residual>) -> Result<Arc<Vec<Residual>>, ProtobufConversionError> {
    Ok(Arc::new(
        rs.into_iter()
            .map(Residual::try_from)
            .collect::<Result<_, _>>()?,
    ))
}

impl TryFrom<models::Residual> for Residual {
    type Error = ProtobufConversionError;
    fn try_from(v: models::Residual) -> Result<Self, ProtobufConversionError> {
        let invalid = |what: &str, e: prost::UnknownEnumValue| {
            ProtobufConversionError::InvalidValue(format!("invalid {what}: {e}"))
        };
        let ty =
            types::Type::try_from(v.ty.ok_or_else(|| ProtobufConversionError::missing("ty"))?)?;
        let kind = match v
            .residual_kind
            .ok_or_else(|| ProtobufConversionError::missing("residual_kind"))?
        {
            Kind::Val(expr) => {
                let value = ast::Value::try_from(expr)?;
                return Ok(Residual::Concrete { value, ty });
            }
            Kind::Error(unit) => {
                match models::residual::Error::try_from(unit).map_err(|e| invalid("error", e))? {
                    models::residual::Error::Unit => return Ok(Residual::Error(ty)),
                }
            }
            Kind::Var(var) => ResidualKind::Var(ast::Var::from(
                models::expr::Var::try_from(var).map_err(|e| invalid("var", e))?,
            )),
            Kind::If(msg) => ResidualKind::If {
                test_expr: operand(msg.test_expr, "test_expr")?,
                then_expr: operand(msg.then_expr, "then_expr")?,
                else_expr: operand(msg.else_expr, "else_expr")?,
            },
            Kind::And(msg) => ResidualKind::And {
                left: operand(msg.left, "left")?,
                right: operand(msg.right, "right")?,
            },
            Kind::Or(msg) => ResidualKind::Or {
                left: operand(msg.left, "left")?,
                right: operand(msg.right, "right")?,
            },
            Kind::UApp(msg) => ResidualKind::UnaryApp {
                op: ast::UnaryOp::from(
                    models::expr::unary_app::Op::try_from(msg.op)
                        .map_err(|e| invalid("unary op", e))?,
                ),
                arg: operand(msg.expr, "expr")?,
            },
            Kind::BApp(msg) => ResidualKind::BinaryApp {
                op: ast::BinaryOp::from(
                    models::expr::binary_app::Op::try_from(msg.op)
                        .map_err(|e| invalid("binary op", e))?,
                ),
                arg1: operand(msg.left, "left")?,
                arg2: operand(msg.right, "right")?,
            },
            Kind::ExtApp(msg) => ResidualKind::ExtensionFunctionApp {
                fn_name: ast::Name::try_from(
                    msg.fn_name
                        .ok_or_else(|| ProtobufConversionError::missing("fn_name"))?,
                )?,
                args: operand_list(msg.args)?,
            },
            Kind::GetAttr(msg) => ResidualKind::GetAttr {
                expr: operand(msg.expr, "expr")?,
                attr: msg.attr.into(),
            },
            Kind::HasAttr(msg) => ResidualKind::HasAttr {
                expr: operand(msg.expr, "expr")?,
                attr: msg.attr.into(),
            },
            Kind::ExtHasAttr(msg) => ResidualKind::ExtHasAttr {
                expr: operand(msg.expr, "expr")?,
                attrs: nonempty::NonEmpty::from_vec(
                    msg.attrs.into_iter().map(smol_str::SmolStr::from).collect(),
                )
                .ok_or_else(|| ProtobufConversionError::missing("attrs"))?,
            },
            Kind::Like(msg) => ResidualKind::Like {
                expr: operand(msg.expr, "expr")?,
                pattern: msg
                    .pattern
                    .into_iter()
                    .map(ast::PatternElem::try_from)
                    .collect::<Result<Vec<_>, _>>()?
                    .into(),
            },
            Kind::Is(msg) => ResidualKind::Is {
                expr: operand(msg.expr, "expr")?,
                entity_type: ast::EntityType::try_from(
                    msg.entity_type
                        .ok_or_else(|| ProtobufConversionError::missing("entity_type"))?,
                )?,
            },
            Kind::Set(msg) => ResidualKind::Set(operand_list(msg.elements)?),
            Kind::Record(msg) => ResidualKind::Record(Arc::new(
                msg.items
                    .into_iter()
                    .map(|(k, r)| Ok((k.into(), Residual::try_from(r)?)))
                    .collect::<Result<_, ProtobufConversionError>>()?,
            )),
        };
        Ok(Residual::Partial { kind, ty })
    }
}

/// Checks the same invariants as [`ast::Expr::try_validate`]
///
/// Note that this does not typecheck the residual (validate that the annotated
/// types match the encoded expression).
pub(super) fn validate_residual(r: &Residual) -> Result<(), ProtobufConversionError> {
    let Residual::Partial { kind, .. } = r else {
        return Ok(());
    };
    match kind {
        ResidualKind::ExtensionFunctionApp { fn_name, args } => {
            let ext_fn = Extensions::all_available().func(fn_name).map_err(|_| {
                ProtobufConversionError::InvalidValue(format!(
                    "unknown extension function `{fn_name}`"
                ))
            })?;
            if ext_fn.style() == ast::CallStyle::MethodStyle && args.is_empty() {
                return Err(ProtobufConversionError::InvalidValue(format!(
                    "method-style extension function `{fn_name}` requires a receiver argument"
                )));
            }
        }
        ResidualKind::ExtHasAttr { attrs, .. } => {
            if let Some(attr) = attrs.iter().find(|a| !ast::is_normalized_ident(a)) {
                return Err(ProtobufConversionError::InvalidValue(format!(
                    "extended has attribute `{attr}` is not a valid identifier"
                )));
            }
        }
        _ => {}
    }
    operands_of(kind)
        .into_iter()
        .try_for_each(validate_residual)
}

fn operands_of(kind: &ResidualKind) -> Vec<&Residual> {
    match kind {
        ResidualKind::Var(_) => vec![],
        ResidualKind::If {
            test_expr,
            then_expr,
            else_expr,
        } => vec![test_expr, then_expr, else_expr],
        ResidualKind::And { left, right } | ResidualKind::Or { left, right } => vec![left, right],
        ResidualKind::BinaryApp { arg1, arg2, .. } => vec![arg1, arg2],
        ResidualKind::UnaryApp { arg: expr, .. }
        | ResidualKind::GetAttr { expr, .. }
        | ResidualKind::HasAttr { expr, .. }
        | ResidualKind::ExtHasAttr { expr, .. }
        | ResidualKind::Like { expr, .. }
        | ResidualKind::Is { expr, .. } => vec![expr],
        ResidualKind::ExtensionFunctionApp { args: rs, .. } | ResidualKind::Set(rs) => {
            rs.iter().collect()
        }
        ResidualKind::Record(attrs) => attrs.values().collect(),
    }
}

impl TryFrom<&api::ResidualPolicySet> for models::ResidualPolicySet {
    type Error = ProtobufConversionError;
    fn try_from(v: &api::ResidualPolicySet) -> Result<Self, ProtobufConversionError> {
        let policies =
            v.0.iter()
                .map(|(id, p)| {
                    Ok(models::ResidualPolicy {
                        id: id.as_ref().to_string(),
                        annotations: encode_annotations(p.annotations.iter()),
                        effect: models::Effect::from(&p.effect).into(),
                        residual: Some(models::Residual::try_from(&p.residual)?),
                    })
                })
                .collect::<Result<_, ProtobufConversionError>>()?;
        Ok(Self { policies })
    }
}

impl TryFrom<models::ResidualPolicySet> for api::ResidualPolicySet {
    type Error = ProtobufConversionError;
    fn try_from(v: models::ResidualPolicySet) -> Result<Self, ProtobufConversionError> {
        let mut policies = BTreeMap::new();
        for p in v.policies {
            let id = ast::PolicyID::from_string(p.id);
            let effect = models::Effect::try_from(p.effect).map_err(|e| {
                ProtobufConversionError::InvalidValue(format!("invalid effect: {e}"))
            })?;
            let residual = Residual::try_from(
                p.residual
                    .ok_or_else(|| ProtobufConversionError::missing("residual"))?,
            )?;
            let entry = api::ResidualPolicyEntry {
                effect: ast::Effect::from(effect),
                annotations: decode_annotations(p.annotations)?,
                residual,
            };
            if policies.insert(id.clone(), entry).is_some() {
                return Err(ProtobufConversionError::InvalidValue(format!(
                    "duplicate id `{id}` in `policies`"
                )));
            }
        }
        Ok(Self(policies))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::proto::traits::{
        DecodeError, EncodeCheck as _, EncodeError, Protobuf as _, MAX_ENCODE_DEPTH,
    };
    use crate::{
        Context, Decision, Entities, EntityUid, PartialEntities, PartialEntityUid, PartialRequest,
        PolicyId, PolicySet, Request, ResidualPolicySet, Schema, SlotId,
    };
    use cool_asserts::assert_matches;
    use models::residual as msg;
    use prost::Message as _;
    use similar_asserts::assert_eq;
    use std::collections::BTreeSet;
    use std::str::FromStr;
    use types::Type;

    /// Decoding lifts singleton boolean types, so this compares encodings.
    #[track_caller]
    fn assert_roundtrip(r: &Residual) {
        let msg = models::Residual::try_from(r).unwrap();
        let decoded =
            Residual::try_from(models::Residual::decode(&msg.encode_to_vec()[..]).unwrap())
                .unwrap();
        assert_eq!(models::Residual::try_from(&decoded).unwrap(), msg);
    }

    #[test]
    fn each_kind_roundtrip() {
        use ResidualKind as RK;
        let p = |kind| {
            Arc::new(Residual::Partial {
                kind,
                ty: Type::singleton_boolean(true),
            })
        };
        let err = || Residual::Error(Type::set(Arc::new(Type::singleton_boolean(false))));
        let ctx = || p(RK::Var(ast::Var::Context));
        let get = |attr: &str| {
            p(RK::GetAttr {
                expr: ctx(),
                attr: attr.into(),
            })
        };
        let values = Arc::new(Residual::Concrete {
            value: ast::Value::try_from(models::Expr::from(
                &r#"[decimal("-1.2345"), ip("10.0.0.0/8"), duration("-1d2h3m4s5ms"),
                    datetime("2024-01-01").offset(duration("1h")),
                    User::"alice", A::B::"\"\\\n\u{1F408}", {a: false}]"#
                    .parse::<ast::Expr>()
                    .unwrap(),
            ))
            .unwrap(),
            ty: Type::set(Arc::new(Type::singleton_boolean(true))),
        });
        let kinds = [
            RK::If {
                test_expr: ctx(),
                then_expr: values,
                else_expr: Arc::new(err()),
            },
            RK::And {
                left: ctx(),
                right: Arc::new(err()),
            },
            RK::Or {
                left: ctx(),
                right: get("b"),
            },
            RK::UnaryApp {
                op: ast::UnaryOp::Neg,
                arg: get("n"),
            },
            RK::BinaryApp {
                op: ast::BinaryOp::LessEq,
                arg1: get("n"),
                arg2: Arc::new(err()),
            },
            RK::ExtensionFunctionApp {
                fn_name: "decimal".parse().unwrap(),
                args: Arc::new(vec![err()]),
            },
            RK::HasAttr {
                expr: ctx(),
                attr: "".into(),
            },
            RK::ExtHasAttr {
                expr: ctx(),
                attrs: nonempty::nonempty!["a".into(), "b".into()],
            },
            RK::Like {
                expr: get("s"),
                pattern: vec![ast::PatternElem::Char('*'), ast::PatternElem::Wildcard].into(),
            },
            RK::Is {
                expr: ctx(),
                entity_type: "NS::User".parse().unwrap(),
            },
            RK::Set(Arc::new(vec![err()])),
            RK::Record(Arc::new(BTreeMap::from([("a".into(), err())]))),
        ];
        for kind in kinds {
            assert_roundtrip(&p(kind));
        }
    }

    #[test]
    fn decode_rejects_malformed() {
        let ty = || Some(models::Type::from(&Type::primitive_boolean()));
        let error = || {
            Some(Box::new(models::Residual {
                ty: ty(),
                residual_kind: Some(Kind::Error(msg::Error::Unit.into())),
            }))
        };
        for (r, msg) in [
            (
                models::Residual {
                    ty: None,
                    ..*error().unwrap()
                },
                "missing required field `ty`",
            ),
            (
                models::Residual {
                    ty: ty(),
                    residual_kind: Some(Kind::And(Box::new(msg::And {
                        left: error(),
                        right: None,
                    }))),
                },
                "missing required field `right`",
            ),
            (
                models::Residual {
                    ty: ty(),
                    residual_kind: Some(Kind::UApp(Box::new(msg::UnaryApp {
                        op: 99,
                        expr: error(),
                    }))),
                },
                "invalid unary op: unknown enumeration value 99",
            ),
        ] {
            assert_matches!(Residual::try_from(r), Err(e) => assert_eq!(e.to_string(), msg));
        }
    }

    #[test]
    fn encode_rejects_unsupported_types() {
        for ty in [
            Type::Never,
            Type::Entity(types::EntityKind::AnyEntity),
            Type::record_with_attributes(None, types::OpenTag::OpenAttributes),
            Type::Set { element_type: None },
            Type::set(Arc::new(Type::Never)),
        ] {
            assert_matches!(
                models::Residual::try_from(&Residual::Error(ty)),
                Err(e) => assert!(e.to_string().ends_with("has no protobuf encoding"), "{e}")
            );
        }
    }

    fn uid(s: &str) -> EntityUid {
        EntityUid::from_str(s).unwrap()
    }

    // The order of reasons and errors isn't deterministic.
    fn summary(r: &crate::Response) -> (Decision, BTreeSet<String>, BTreeSet<String>) {
        let d = r.diagnostics();
        let reasons = d.reason().map(ToString::to_string).collect();
        (
            r.decision(),
            reasons,
            d.errors().map(ToString::to_string).collect(),
        )
    }

    #[test]
    fn roundtrip_and_reauthorize() {
        let (schema, _) = Schema::from_cedarschema_str(
            "entity User = { age: Long }; entity Account;
            action View appliesTo { principal: User, resource: Account, context: { flag: Bool, n: Long } };",
        )
        .unwrap();
        let mut policies = PolicySet::from_str(
            r#"
            // `<residual> && <overflowing arithmetic>`
            @a("b") permit(principal, action, resource) when { context.flag && principal.age + 9223372036854775807 > context.n };
            // `<residual> || <overflowing arithmetic>`
            forbid(principal, action, resource) when { !context.flag || 9223372036854775807 * principal.age == context.n };
            // Entirely an error
            permit(principal, action, resource) when { principal.age - 9223372036854775807 - 99 > 0 };
            permit(principal, action, resource) when { context.n > 3 };
            @t("u") forbid(principal == ?principal, action, resource) when { context.n == 7 };
            "#,
        )
        .unwrap();
        let link = [(SlotId::principal(), uid(r#"User::"u""#))].into();
        policies
            .link(PolicyId::new("policy4"), PolicyId::new("link"), link)
            .unwrap();
        let entities = Entities::from_json_value(
            serde_json::json!([
                { "uid": { "type": "User", "id": "u" }, "attrs": { "age": 10 }, "parents": [] },
                { "uid": { "type": "Account", "id": "a" }, "attrs": {}, "parents": [] },
            ]),
            Some(&schema),
        )
        .unwrap();
        let partial_entities = PartialEntities::from_concrete(entities.clone(), &schema).unwrap();
        // The context is unknown.
        let request = PartialRequest::new(
            PartialEntityUid::from_concrete(uid(r#"User::"u""#)),
            uid(r#"Action::"View""#),
            PartialEntityUid::from_concrete(uid(r#"Account::"a""#)),
            None,
            &schema,
        )
        .unwrap();
        let response = policies.tpe(&request, &partial_entities, &schema).unwrap();
        let residuals = response.residual_policy_set();

        // The `PolicySet` of the residuals does not round-trip ...
        assert_matches!(
            PolicySet::decode(&response.policy_set().encode().unwrap()[..]),
            Err(DecodeError::Conversion(_))
        );
        // ... but the `ResidualPolicySet` does, through the checked decoder.
        let decoded = ResidualPolicySet::decode(&residuals.encode().unwrap()[..]).unwrap();
        // Compare messages rather than bytes, as maps are encoded in any order.
        assert_eq!(
            models::ResidualPolicySet::try_from(&decoded).unwrap(),
            models::ResidualPolicySet::try_from(&residuals).unwrap()
        );

        for (flag, n, decision) in [
            // Only `policy3` is satisfied.
            (true, 5, Decision::Allow),
            // The forbid from `link` is satisfied.
            (true, 7, Decision::Deny),
            // `policy1` is satisfied.
            (false, 5, Decision::Deny),
        ] {
            let context = serde_json::json!({ "flag": flag, "n": n });
            let context = Context::from_json_value(context, None).unwrap();
            let (u, view, a) = (
                uid(r#"User::"u""#),
                uid(r#"Action::"View""#),
                uid(r#"Account::"a""#),
            );
            let request = Request::new(u, view, a, context, Some(&schema)).unwrap();
            let expected = response.reauthorize(&request, &entities).unwrap();
            let actual = summary(&decoded.is_authorized(&request, &entities));
            assert_eq!(actual, summary(&expected));
            assert_eq!(actual.0, decision);
        }
    }

    fn single(r: &Residual) -> models::ResidualPolicySet {
        models::ResidualPolicySet {
            policies: vec![models::ResidualPolicy {
                id: "p".into(),
                residual: Some(models::Residual::try_from(r).unwrap()),
                ..Default::default()
            }],
        }
    }

    #[test]
    fn decode_rejects_error_calls_and_duplicate_ids() {
        let call = Residual::Partial {
            kind: ResidualKind::ExtensionFunctionApp {
                fn_name: "error".parse().unwrap(),
                args: Arc::new(vec![]),
            },
            ty: Type::primitive_boolean(),
        };
        let mut msg = single(&call);
        assert_matches!(
            ResidualPolicySet::decode(&msg.encode_to_vec()[..]),
            Err(e) => assert_eq!(e.to_string(), "invalid: invalid residual of policy `p`: unknown extension function `error`")
        );
        assert_matches!(
            ResidualPolicySet::decode_unchecked(&msg.encode_to_vec()[..]),
            Ok(_)
        );
        msg.policies.push(msg.policies[0].clone());
        assert_matches!(
            ResidualPolicySet::decode_unchecked(&msg.encode_to_vec()[..]),
            Err(e) => assert_eq!(e.to_string(), "duplicate id `p` in `policies`")
        );
    }

    fn leaf() -> models::Residual {
        models::Residual {
            ty: Some(models::Type::from(&Type::primitive_boolean())),
            residual_kind: Some(Kind::Var(0)),
        }
    }

    /// `r` nested in one message of kind `name`.
    fn wrap(name: &str, r: models::Residual) -> models::Residual {
        let r = Some(Box::new(r));
        let residual_kind = match name {
            "if" => Kind::If(Box::new(msg::If {
                else_expr: r,
                ..Default::default()
            })),
            "and" => Kind::And(Box::new(msg::And {
                right: r,
                ..Default::default()
            })),
            "or" => Kind::Or(Box::new(msg::Or {
                right: r,
                ..Default::default()
            })),
            "unary" => Kind::UApp(Box::new(msg::UnaryApp { op: 0, expr: r })),
            "binary" => Kind::BApp(Box::new(msg::BinaryApp {
                right: r,
                ..Default::default()
            })),
            "ext" => Kind::ExtApp(msg::ExtensionFunctionApp {
                fn_name: Some(models::Name::from(&"decimal".parse::<ast::Name>().unwrap())),
                args: r.into_iter().map(|r| *r).collect(),
            }),
            "get_attr" => Kind::GetAttr(Box::new(msg::GetAttr {
                expr: r,
                attr: "a".into(),
            })),
            "has_attr" => Kind::HasAttr(Box::new(msg::HasAttr {
                expr: r,
                attr: "a".into(),
            })),
            "ext_has_attr" => Kind::ExtHasAttr(Box::new(msg::ExtHasAttr {
                expr: r,
                attrs: vec!["a".into()],
            })),
            "like" => Kind::Like(Box::new(msg::Like {
                expr: r,
                pattern: vec![models::expr::like::PatternElem::from(
                    &ast::PatternElem::Wildcard,
                )],
            })),
            "is" => Kind::Is(Box::new(msg::Is {
                expr: r,
                entity_type: Some(models::Name::from(&"User".parse::<ast::Name>().unwrap())),
            })),
            "set" => Kind::Set(msg::Set {
                elements: r.into_iter().map(|r| *r).collect(),
            }),
            // "record"
            _ => Kind::Record(msg::Record {
                items: r.into_iter().map(|r| ("a".into(), *r)).collect(),
            }),
        };
        models::Residual {
            residual_kind: Some(residual_kind),
            ..leaf()
        }
    }

    #[track_caller]
    fn assert_depth_limit(name: &str, build: impl Fn(usize) -> models::Residual, limit: usize) {
        let ok = build(limit);
        assert!(ok.check_for_encode().is_ok(), "{name}: expected Ok");
        assert!(
            models::Residual::decode(&ok.encode_to_vec()[..]).is_ok(),
            "{name}: decoding failed despite depth check"
        );
        assert_matches!(
            build(limit + 1).check_for_encode(),
            Err(EncodeError::MaxDepthExceeded),
            "{name}: expected MaxDepthExceeded"
        );
    }

    #[test]
    fn depth_all_residual_variants_at_limit() {
        let nest =
            |name, leaf: models::Residual| move |n| (0..n).fold(leaf.clone(), |r, _| wrap(name, r));
        // Each nesting costs 2 prost levels and the root 1, and the leaf's
        // `ty` is one level below it.
        let max_nesting = (MAX_ENCODE_DEPTH - 2) / 2;
        for name in [
            "if",
            "and",
            "or",
            "unary",
            "binary",
            "ext",
            "get_attr",
            "has_attr",
            "ext_has_attr",
            "like",
            "is",
            "set",
        ] {
            assert_depth_limit(name, nest(name, leaf()), max_nesting);
        }
        // A record nesting costs 3
        assert_depth_limit("record", nest("record", leaf()), (MAX_ENCODE_DEPTH - 2) / 3);
        // A literal EUID adds 4: Val(Expr(Literal(EntityUid(Name))))
        let euid = ast::Value::from(ast::EntityUID::with_eid_and_type("User", "a").unwrap());
        let val = models::Residual {
            residual_kind: Some(Kind::Val(models::Expr::from(&euid))),
            ..leaf()
        };
        assert_depth_limit("val", nest("or", val), (MAX_ENCODE_DEPTH - 5) / 2);
        // Each set element type adds 1
        let deep_ty = |n| models::Residual {
            ty: Some(models::Type::from(
                &(0..n).fold(Type::primitive_long(), |t, _| Type::set(Arc::new(t))),
            )),
            residual_kind: Some(Kind::Error(msg::Error::Unit.into())),
        };
        assert_depth_limit("ty", deep_ty, MAX_ENCODE_DEPTH - 2);
    }
}
