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

//! Public-API tests for the experimental `uint256` extension (RFC 117):
//! JSON encodings, schema typing, strict validation, PST, and TPE. The
//! `feature_off` module checks that nothing changes without the feature.

use cedar_policy::{PolicySet, Schema, Validator};
use std::str::FromStr;

/// A schema with `uint256` attributes in context and on an entity, in the
/// Cedar schema syntax.
const SCHEMA: &str = r#"
    entity User;
    entity Account { limit: uint256, limits?: Set<uint256> };
    action transfer appliesTo {
        principal: User,
        resource: Account,
        context: { value: uint256, count: Long, name: String, when?: datetime, amt?: decimal }
    };
"#;

#[cfg(feature = "uint256")]
#[expect(clippy::unwrap_used, reason = "test helpers")]
mod feature_on {
    use super::*;
    use cedar_policy::{
        Authorizer, Context, Decision, Entities, EntityUid, Expression, Policy, PolicyId, Request,
        RestrictedExpression, SchemaFragment, ValidationMode,
    };
    use cool_asserts::assert_matches;
    use serde_json::json;

    /// 2^256 - 1, the largest uint256 value, in decimal.
    const MAX_DEC: &str =
        "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    /// 2^256, the smallest value out of uint256 range, in decimal.
    const MAX_PLUS_ONE_DEC: &str =
        "115792089237316195423570985008687907853269984665640564039457584007913129639936";

    fn schema() -> Schema {
        Schema::from_cedarschema_str(SCHEMA).unwrap().0
    }

    fn validate(src: &str) -> Vec<String> {
        let pset = PolicySet::from_str(src).unwrap();
        Validator::new(schema())
            .validate(&pset, ValidationMode::Strict)
            .validation_errors()
            .map(ToString::to_string)
            .collect()
    }

    fn uid(s: &str) -> EntityUid {
        EntityUid::from_str(s).unwrap()
    }

    fn account_entities(limit: serde_json::Value) -> Entities {
        Entities::from_json_value(
            json!([{ "uid": { "type": "Account", "id": "a" }, "attrs": { "limit": limit }, "parents": [] }]),
            Some(&schema()),
        )
        .unwrap()
    }

    fn context(value: serde_json::Value) -> Result<Context, cedar_policy::ContextJsonError> {
        Context::from_json_value(
            json!({ "value": value, "count": 1, "name": "n" }),
            Some((&schema(), &uid(r#"Action::"transfer""#))),
        )
    }

    fn decide(policy: &str, value: serde_json::Value, limit: serde_json::Value) -> Decision {
        let request = Request::new(
            uid(r#"User::"u""#),
            uid(r#"Action::"transfer""#),
            uid(r#"Account::"a""#),
            context(value).unwrap(),
            Some(&schema()),
        )
        .unwrap();
        let pset = PolicySet::from_str(policy).unwrap();
        Authorizer::new()
            .is_authorized(&request, &pset, &account_entities(limit))
            .decision()
    }

    /// The RFC's basic example, verbatim: a transfer of 10^19 or more is
    /// forbidden unless it has at least two approvals. Both branches of the
    /// `unless` are covered, with both outcomes for the approval branch.
    #[test]
    fn rfc_basic_example() {
        let schema = Schema::from_cedarschema_str(
            r#"entity User; entity Account;
            action signTransaction appliesTo {
                principal: User, resource: Account,
                context: { value: uint256, approvals?: Long }
            };"#,
        )
        .unwrap()
        .0;
        let policies = r#"permit(principal, action, resource);
forbid (
  principal,
  action == Action::"signTransaction",
  resource
)
unless {
  context.value < uint256("10000000000000000000") ||   // 10 ETH in wei
  (context has approvals && context.approvals >= 2)
};"#;
        let pset = PolicySet::from_str(policies).unwrap();
        assert!(Validator::new(schema.clone())
            .validate(&pset, ValidationMode::Strict)
            .validation_passed());
        let action = uid(r#"Action::"signTransaction""#);
        let decide = |context: serde_json::Value| {
            let context = Context::from_json_value(context, Some((&schema, &action))).unwrap();
            let request = Request::new(
                uid(r#"User::"u""#),
                action.clone(),
                uid(r#"Account::"a""#),
                context,
                Some(&schema),
            )
            .unwrap();
            Authorizer::new()
                .is_authorized(&request, &pset, &Entities::empty())
                .decision()
        };
        for (context, expected) in [
            // below the threshold: allowed with no approvals
            (json!({ "value": "9999999999999999999" }), Decision::Allow),
            // at or above the threshold: denied without two approvals
            (json!({ "value": "0x8ac7230489e80000" }), Decision::Deny),
            (
                json!({ "value": "10000000000000000000", "approvals": 1 }),
                Decision::Deny,
            ),
            (json!({ "value": MAX_DEC }), Decision::Deny),
            // ... and allowed with them
            (
                json!({ "value": "10000000000000000000", "approvals": 2 }),
                Decision::Allow,
            ),
            (json!({ "value": MAX_DEC, "approvals": 3 }), Decision::Allow),
        ] {
            assert_eq!(decide(context.clone()), expected, "{context}");
        }
    }

    #[test]
    fn json_escape_and_implicit_constructor() {
        let policy =
            r#"permit(principal, action, resource) when { context.value <= resource.limit };"#;
        // `__extn` escape and the schema-directed implicit form, in both spellings
        for (value, limit, expected) in [
            (
                json!({ "__extn": { "fn": "uint256", "arg": "10" } }),
                json!("0x0a"),
                Decision::Allow,
            ),
            (
                json!("11"),
                json!({ "__extn": { "fn": "uint256", "arg": "10" } }),
                Decision::Deny,
            ),
            (
                json!(format!("0x{}", "0".repeat(64))),
                json!("0"),
                Decision::Allow,
            ),
            (json!(MAX_DEC), json!(MAX_DEC), Decision::Allow),
        ] {
            assert_eq!(
                decide(policy, value.clone(), limit.clone()),
                expected,
                "{value} {limit}"
            );
        }
    }

    #[test]
    fn json_rejects_invalid_values() {
        // invalid strings are rejected when the context JSON is parsed
        for value in [
            json!("-1"),
            json!(MAX_PLUS_ONE_DEC),
            json!("1.0"),
            json!("0X10"),
            json!({ "__extn": { "fn": "uint256", "arg": "-1" } }),
        ] {
            assert_matches!(context(value.clone()), Err(_), "{value}");
        }
        let err = context(json!("-1")).unwrap_err();
        assert!(format!("{:?}", miette::Report::new(err)).contains("negative"));
    }

    /// A value of another type where the schema says `uint256` is rejected by
    /// request validation (context) and by entity parsing (attributes).
    #[test]
    fn json_rejects_mistyped_values() {
        for value in [
            json!(10),
            json!({ "__extn": { "fn": "decimal", "arg": "1.0" } }),
            json!({ "__extn": { "fn": "datetime", "arg": "2024-01-01" } }),
        ] {
            let request = context(value.clone()).and_then(|context| {
                Ok(Request::new(
                    uid(r#"User::"u""#),
                    uid(r#"Action::"transfer""#),
                    uid(r#"Account::"a""#),
                    context,
                    Some(&schema()),
                ))
            });
            assert_matches!(request, Err(_) | Ok(Err(_)), "{value}");
            let entities = Entities::from_json_value(
                json!([{ "uid": { "type": "Account", "id": "a" }, "attrs": { "limit": value }, "parents": [] }]),
                Some(&schema()),
            );
            assert_matches!(entities, Err(_), "{value}");
        }
    }

    /// Another extension's escape where the schema expects `uint256`, or a
    /// `uint256` escape where it expects another extension type, is rejected
    /// by `Request::new` validation and by entity loading. Context parsing
    /// itself accepts it: rejecting it at parse time is a separate fix, not
    /// part of this prototype.
    #[test]
    fn mistyped_extension_escapes_are_rejected_by_request_validation() {
        let request = |context: Context| {
            Request::new(
                uid(r#"User::"u""#),
                uid(r#"Action::"transfer""#),
                uid(r#"Account::"a""#),
                context,
                Some(&schema()),
            )
        };
        let parse = |v: serde_json::Value| {
            Context::from_json_value(v, Some((&schema(), &uid(r#"Action::"transfer""#))))
        };
        let mistyped_for_uint256 = [
            json!({ "__extn": { "fn": "decimal", "arg": "1.0" } }),
            json!({ "__extn": { "fn": "datetime", "arg": "2024-01-01" } }),
            json!({ "fn": "decimal", "arg": "1.0" }),
            json!({ "__extn": { "fn": "ip", "arg": "10.0.0.1" } }),
        ];
        for value in &mistyped_for_uint256 {
            // parses today; parse-time rejection is a separate fix
            let ctx = context(value.clone()).unwrap();
            assert_matches!(request(ctx), Err(_), "request: {value}");
            let entities = Entities::from_json_value(
                json!([{ "uid": { "type": "Account", "id": "a" },
                         "attrs": { "limit": "1", "limits": [value] }, "parents": [] }]),
                Some(&schema()),
            );
            assert_matches!(entities, Err(_), "entity set element: {value}");
        }
        let as_uint256 = json!({ "__extn": { "fn": "uint256", "arg": "1" } });
        for field in ["when", "amt"] {
            let ctx =
                parse(json!({ "value": "1", "count": 1, "name": "n", field: as_uint256.clone() }))
                    .unwrap();
            assert_matches!(request(ctx), Err(_), "uint256 escape for {field}");
        }
        // the well-typed escapes pass both steps
        assert_matches!(request(context(as_uint256).unwrap()), Ok(_));
        let ctx = parse(json!({ "value": "1", "count": 1, "name": "n",
                                 "amt": { "__extn": { "fn": "decimal", "arg": "1.0" } } }))
        .unwrap();
        assert_matches!(request(ctx), Ok(_));
    }

    #[test]
    fn entity_json_round_trip_and_set_dedup() {
        let entities = Entities::from_json_value(
            json!([{
                "uid": { "type": "Account", "id": "a" },
                "attrs": { "limit": "0x0a", "limits": ["1", "0x1", "2", "0002"] },
                "parents": []
            }]),
            Some(&schema()),
        )
        .unwrap();
        // the output also holds the schema's action entities, in no fixed order
        let account = |entities: &Entities| {
            entities
                .to_json_value()
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["uid"]["type"] == "Account")
                .cloned()
                .unwrap()
        };
        let out = account(&entities);
        // each value keeps the spelling it was constructed from, and re-parses to the same value
        let attrs = &out["attrs"];
        assert_eq!(
            attrs["limit"],
            json!({ "__extn": { "fn": "uint256", "arg": "0x0a" } })
        );
        assert_eq!(attrs["limits"].as_array().unwrap().len(), 2, "{attrs}");
        let reparsed = Entities::from_json_value(json!([out.clone()]), Some(&schema())).unwrap();
        assert_eq!(account(&reparsed), out);
    }

    #[test]
    fn est_round_trip() {
        let src =
            r#"permit(principal, action, resource) when { context.value > uint256("0xff") };"#;
        let policy = Policy::parse(None, src).unwrap();
        let est = policy.to_json().unwrap();
        assert_eq!(
            est["conditions"][0]["body"][">"]["right"],
            json!({ "uint256": [ { "Value": "0xff" } ] })
        );
        let back = Policy::from_json(None, est.clone()).unwrap();
        assert_eq!(back.to_json().unwrap(), est);
    }

    #[test]
    fn pst_round_trip() {
        let src = r#"permit(principal, action, resource) when { context.value >= uint256("7") };"#;
        let policy = Policy::parse(Some(PolicyId::new("p")), src).unwrap();
        let pst = policy.to_pst().unwrap();
        let back = Policy::from_pst(pst).unwrap();
        assert_eq!(back.to_string(), policy.to_string());
    }

    #[test]
    fn restricted_expression_and_expression_constructors() {
        let e = Expression::new_uint256("16");
        assert_eq!(e.to_string(), r#"uint256("16")"#);
        // a context built from the restricted constructor compares by value
        let context = Context::from_pairs([
            ("value".into(), RestrictedExpression::new_uint256("0x10")),
            ("count".into(), RestrictedExpression::new_long(1)),
            ("name".into(), RestrictedExpression::new_string("n".into())),
        ])
        .unwrap();
        let request = Request::new(
            uid(r#"User::"u""#),
            uid(r#"Action::"transfer""#),
            uid(r#"Account::"a""#),
            context,
            Some(&schema()),
        )
        .unwrap();
        let pset = PolicySet::from_str(
            r#"permit(principal, action, resource) when { context.value == uint256("16") };"#,
        )
        .unwrap();
        let decision = Authorizer::new()
            .is_authorized(&request, &pset, &account_entities(json!("0")))
            .decision();
        assert_eq!(decision, Decision::Allow);
    }

    /// Evaluates `policy` against the standard request (value 5, limit 9) and
    /// reports the decision and the number of evaluation errors.
    fn evaluate(policy: &str) -> (Decision, usize) {
        let request = Request::new(
            uid(r#"User::"u""#),
            uid(r#"Action::"transfer""#),
            uid(r#"Account::"a""#),
            context(json!("5")).unwrap(),
            Some(&schema()),
        )
        .unwrap();
        let pset = PolicySet::from_str(policy).unwrap();
        let entities = Entities::from_json_value(
            json!([{ "uid": { "type": "Account", "id": "a" },
                     "attrs": { "limit": "9", "limits": ["1", "0x9"] }, "parents": [] }]),
            Some(&schema()),
        )
        .unwrap();
        let resp = Authorizer::new().is_authorized(&request, &pset, &entities);
        (resp.decision(), resp.diagnostics().errors().count())
    }

    fn permit_when(cond: &str) -> String {
        format!("permit(principal, action, resource) when {{ {cond} }};")
    }

    /// `uint256` is a type of its own for the validator: it does not mix with
    /// `Long`, `decimal`, `datetime` or `duration` in comparisons, sets,
    /// records, membership calls or conditional branches, in either operand
    /// order.
    #[test]
    fn strict_validation_separates_uint256_from_other_types() {
        let others = [
            "1",
            r#"decimal("1.0")"#,
            r#"datetime("2024-01-01")"#,
            r#"duration("1h")"#,
            r#""5""#,
        ];
        for other in others {
            for cond in [
                format!("context.value == {other}"),
                format!("{other} == context.value"),
                format!("context.value != {other}"),
                format!("{other} != context.value"),
                format!("context.value < {other}"),
                format!("{other} < context.value"),
                format!("context.value <= {other}"),
                format!("{other} >= context.value"),
                format!("[context.value, {other}].isEmpty()"),
                format!("[context.value] == [{other}]"),
                format!("{{a: context.value}} == {{a: {other}}}"),
                format!("(if context.count > 0 then context.value else {other}) == context.value"),
            ] {
                assert!(!validate(&permit_when(&cond)).is_empty(), "{cond}");
            }
            // `has` guards the optional set; the calls themselves mix types
            for call in ["contains", "containsAll", "containsAny"] {
                let arg = if call == "contains" {
                    other.to_string()
                } else {
                    format!("[{other}]")
                };
                let cond = format!("resource has limits && resource.limits.{call}({arg})");
                assert!(!validate(&permit_when(&cond)).is_empty(), "{cond}");
            }
        }
        for cond in ["context.value in resource", "resource in context.value"] {
            assert!(!validate(&permit_when(cond)).is_empty(), "{cond}");
        }
        // the well-typed counterparts are accepted
        for cond in [
            r#"resource has limits && resource.limits.contains(context.value)"#,
            r#"resource has limits && resource.limits.containsAll([context.value, uint256("1")])"#,
            r#"resource has limits && resource.limits.containsAny([resource.limit])"#,
            r#"(if context.count > 0 then context.value else uint256("0")) <= resource.limit"#,
            r#"[context.value, uint256("0x01")].contains(uint256("1"))"#,
            r#"{a: context.value} == {a: uint256("5")}"#,
        ] {
            assert_eq!(validate(&permit_when(cond)), Vec::<String>::new(), "{cond}");
        }
        // a statically unreachable branch is not checked, as for other types
        assert_eq!(
            validate(&permit_when(r#"if false then context.value < 1 else true"#)),
            Vec::<String>::new()
        );
    }

    /// At run time (no validation), ordering against another type and `in`
    /// on a non-entity are errors, while equality is total and collections
    /// may hold mixed values, as for the other extension types.
    #[test]
    fn evaluation_separates_uint256_from_other_types() {
        for cond in [
            "context.value < 1",
            "1 < context.value",
            r#"context.value <= decimal("1.0")"#,
            r#"context.value > datetime("2024-01-01")"#,
            r#"duration("1h") >= context.value"#,
            "context.value in resource",
            r#"context.value.lessThan(decimal("1.0"))"#,
            r#"(if context.count > 0 then context.value else 1) < 1"#,
        ] {
            assert_eq!(evaluate(&permit_when(cond)), (Decision::Deny, 1), "{cond}");
        }
        for (cond, decision) in [
            ("context.value == 5", Decision::Deny),
            ("context.value != 5", Decision::Allow),
            (r#"context.value == decimal("5.0")"#, Decision::Deny),
            (r#"[context.value, 5].contains(5)"#, Decision::Allow),
            (
                r#"[context.value, 5].contains(uint256("0x5"))"#,
                Decision::Allow,
            ),
            (r#"resource.limits.contains(1)"#, Decision::Deny),
            (r#"resource.limits.contains(uint256("9"))"#, Decision::Allow),
            (r#"{a: context.value} == {a: 5}"#, Decision::Deny),
            (
                r#"(if context.count > 0 then context.value else 1) == uint256("5")"#,
                Decision::Allow,
            ),
            (
                r#"(if context.count > 1 then context.value else 1) == 1"#,
                Decision::Allow,
            ),
        ] {
            assert_eq!(evaluate(&permit_when(cond)), (decision, 0), "{cond}");
        }
    }

    /// There is no arithmetic: `+`, `-` and `*` fail validation and
    /// evaluation, and `/` and `%` are not Cedar operators for any type.
    #[test]
    fn no_arithmetic_on_uint256() {
        for op in ["/", "%"] {
            let src = permit_when(&format!(
                r#"context.value {op} uint256("2") == uint256("1")"#
            ));
            assert!(PolicySet::from_str(&src).is_err(), "{src}");
        }
        for op in ["+", "-", "*"] {
            let cond = format!(r#"context.value {op} uint256("2") == uint256("1")"#);
            assert!(!validate(&permit_when(&cond)).is_empty(), "{cond}");
            assert_eq!(evaluate(&permit_when(&cond)), (Decision::Deny, 1), "{cond}");
        }
    }

    /// The JSON forms accepted for a `uint256`, all equal by value.
    #[test]
    fn json_escape_forms() {
        for value in [
            json!({ "__extn": { "fn": "uint256", "arg": "0x0A" } }),
            json!({ "__extn": { "fn": "uint256", "args": ["10"] } }),
            json!({ "fn": "uint256", "arg": "010" }),
            json!({ "fn": "uint256", "args": ["0xa"] }),
            json!("10"),
        ] {
            assert_eq!(
                decide(
                    r#"permit(principal, action, resource) when { context.value == uint256("10") };"#,
                    value.clone(),
                    json!("0")
                ),
                Decision::Allow,
                "{value}"
            );
        }
        for value in [
            json!({ "__extn": { "fn": "uint256", "args": ["1", "2"] } }),
            json!({ "__extn": { "fn": "uint256", "arg": 10 } }),
            json!({ "__extn": { "fn": "uint256", "args": [] } }),
        ] {
            assert_matches!(context(value.clone()), Err(_), "{value}");
        }
    }

    /// Public display and JSON keep the constructor's spelling; equality is
    /// by value.
    #[test]
    fn display_and_serialization_keep_the_spelling() {
        let ctx = context(json!({ "__extn": { "fn": "uint256", "arg": "0x0A" } })).unwrap();
        let shown = ctx.get("value").unwrap().to_string();
        assert!(shown.contains("0x0A"), "{shown}");
        let entities = account_entities(json!({ "__extn": { "fn": "uint256", "arg": "0x0A" } }));
        let out = entities.to_json_value().unwrap().to_string();
        assert!(out.contains(r#""arg":"0x0A""#), "{out}");
        let back = Entities::from_json_value(entities.to_json_value().unwrap(), Some(&schema()));
        assert!(back.is_ok());
    }

    /// The constructor takes exactly one string, in policy text: wrong arity
    /// and a non-string argument are validation errors, not parser panics.
    #[test]
    fn constructor_argument_checks() {
        for cond in [
            r#"uint256("1", "2") == uint256("1")"#,
            r#"uint256() == uint256("1")"#,
            r#"uint256(1) == uint256("1")"#,
            r#"uint256(context.name) == uint256("1")"#,
        ] {
            let src = permit_when(cond);
            let rejected = match PolicySet::from_str(&src) {
                Err(_) => true,
                Ok(_) => !validate(&src).is_empty(),
            };
            assert!(rejected, "{cond}");
        }
    }

    #[test]
    fn strict_validation_accepts_uint256_comparisons() {
        for cond in [
            r#"context.value < uint256("10")"#,
            r#"context.value <= resource.limit"#,
            r#"context.value > uint256("0x0a")"#,
            r#"context.value >= resource.limit"#,
            r#"context.value == uint256("10")"#,
            r#"context.value != resource.limit"#,
            r#"resource has limits && resource.limits.contains(context.value)"#,
        ] {
            let errs = validate(&format!(
                "permit(principal, action, resource) when {{ {cond} }};"
            ));
            assert!(errs.is_empty(), "{cond}: {errs:?}");
        }
    }

    #[test]
    fn strict_validation_rejects_mixed_types_and_arithmetic() {
        for cond in [
            "context.value < 10",
            "10 < context.value",
            "context.value == 10",
            "context.value != context.count",
            r#"context.value == "10""#,
            r#"context.value < decimal("1.0")"#,
            r#"context has amt && context.value < context.amt"#,
            r#"context has when && context.value <= context.when"#,
            "context.value + context.value == context.value",
            "context.value - 1 == context.value",
            "(if context.count > 0 then context.value else 1) == context.value",
            "uint256(context.name) == context.value",
            r#"context.value < uint256("-1")"#,
            r#"context.value < uint256("1.5")"#,
        ] {
            let errs = validate(&format!(
                "permit(principal, action, resource) when {{ {cond} }};"
            ));
            assert!(!errs.is_empty(), "{cond} should fail strict validation");
        }
    }

    #[test]
    fn json_schema_type() {
        let json_schema = json!({
            "": {
                "entityTypes": { "User": {} },
                "actions": { "act": {
                    "appliesTo": {
                        "principalTypes": ["User"],
                        "resourceTypes": ["User"],
                        "context": { "type": "Record", "attributes": {
                            "v": { "type": "Extension", "name": "uint256" }
                        } }
                    }
                } }
            }
        });
        let schema = Schema::from_json_value(json_schema).unwrap();
        let pset = PolicySet::from_str(
            r#"permit(principal, action, resource) when { context.v < uint256("1") };"#,
        )
        .unwrap();
        assert!(Validator::new(schema)
            .validate(&pset, ValidationMode::Strict)
            .validation_passed());
    }

    /// With the feature on, `uint256` is a built-in type name, so linking a
    /// fragment that declares an unqualified entity type of that name fails,
    /// as it does for every other extension type.
    #[test]
    fn linking_rejects_entity_type_shadowing_uint256() {
        let user = Schema::from_cedarschema_str("entity User;").unwrap().0;
        let shadow = Schema::from_cedarschema_str("entity uint256;").unwrap().0;
        assert_matches!(
            Schema::schema_link([user, shadow]),
            Err(cedar_policy::LinkError::ShadowsBuiltinType(_))
        );
        // a namespaced declaration does not shadow anything
        let _ = SchemaFragment::from_cedarschema_str("namespace N { entity uint256; }").unwrap();
    }

    /// Partial evaluation with an unknown `uint256` in the context leaves a
    /// residual comparison; re-authorizing with a value of each spelling, or
    /// of the wrong type, gives the concrete outcomes.
    #[cfg(feature = "partial-eval")]
    #[test]
    fn partial_evaluation_residual_and_reauthorization() {
        let policies = PolicySet::from_str(
            r#"permit(principal, action, resource) when { context.value <= resource.limit };"#,
        )
        .unwrap();
        let context = Context::from_pairs([
            ("value".into(), RestrictedExpression::new_unknown("v")),
            ("count".into(), RestrictedExpression::new_long(1)),
            ("name".into(), RestrictedExpression::new_string("n".into())),
        ])
        .unwrap();
        let request = Request::new(
            uid(r#"User::"u""#),
            uid(r#"Action::"transfer""#),
            uid(r#"Account::"a""#),
            context,
            None,
        )
        .unwrap();
        let entities = account_entities(json!("0x10"));
        let authorizer = Authorizer::new();
        let partial = authorizer.is_authorized_partial(&request, &policies, &entities);
        assert_eq!(partial.decision(), None);
        let residual = partial.nontrivial_residuals().next().unwrap().to_string();
        assert!(residual.contains(r#"uint256("0x10")"#), "{residual}");
        for (value, expected, errors) in [
            (RestrictedExpression::new_uint256("16"), Decision::Allow, 0),
            (RestrictedExpression::new_uint256("0x11"), Decision::Deny, 0),
            (RestrictedExpression::new_long(16), Decision::Deny, 1),
        ] {
            let reauth = partial
                .reauthorize_with_bindings([("v", &value)], &authorizer, &entities)
                .unwrap();
            assert_eq!(reauth.decision(), Some(expected), "{value:?}");
            assert_eq!(reauth.definitely_errored().count(), errors, "{value:?}");
        }
    }

    #[cfg(feature = "tpe")]
    #[test]
    fn tpe_residual_keeps_uint256_and_reauthorizes() {
        use cedar_policy::{PartialEntities, PartialEntityUid, PartialRequest};

        let schema = schema();
        let policies = PolicySet::from_str(
            r#"permit(principal, action, resource) when { context.value <= resource.limit };"#,
        )
        .unwrap();
        let request = PartialRequest::new(
            PartialEntityUid::from_concrete(uid(r#"User::"u""#)),
            uid(r#"Action::"transfer""#),
            PartialEntityUid::new("Account".parse().unwrap(), None),
            Some(context(json!("0x10")).unwrap()),
            &schema,
        )
        .unwrap();
        let partial_entities = PartialEntities::empty();
        let response = policies.tpe(&request, &partial_entities, &schema).unwrap();
        assert_eq!(response.decision(), None);
        let residual = response.residual_policies().next().unwrap().to_string();
        // the residual compares the context value, written in its canonical
        // decimal form (`0x10` is 16), with the unknown resource's attribute
        assert!(
            residual.contains(r#"uint256("16") <= resource.limit"#),
            "{residual}"
        );

        for (limit, expected) in [("16", Decision::Allow), ("15", Decision::Deny)] {
            let request = Request::new(
                uid(r#"User::"u""#),
                uid(r#"Action::"transfer""#),
                uid(r#"Account::"a""#),
                context(json!("0x10")).unwrap(),
                Some(&schema),
            )
            .unwrap();
            let entities = account_entities(json!(limit));
            let reauth = response.reauthorize(&request, &entities).unwrap();
            assert_eq!(reauth.decision(), expected, "limit {limit}");
            assert_eq!(
                Authorizer::new()
                    .is_authorized(&request, &policies, &entities)
                    .decision(),
                expected
            );
        }
    }
}

/// Without the feature, every input path keeps reporting `uint256` as unknown.
#[cfg(not(feature = "uint256"))]
mod feature_off {
    use super::*;
    use cedar_policy::Policy;

    #[test]
    fn policy_text_reports_unknown_function() {
        let err = PolicySet::from_str(
            r#"permit(principal, action, resource) when { uint256("1") == uint256("1") };"#,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("`uint256` is not a valid function"),
            "{err}"
        );
    }

    #[test]
    fn est_reports_unknown_extension_function() {
        let est = serde_json::json!({
            "effect": "permit",
            "principal": { "op": "All" }, "action": { "op": "All" }, "resource": { "op": "All" },
            "conditions": [{ "kind": "when", "body": { "uint256": [ { "Value": "1" } ] } }]
        });
        assert!(Policy::from_json(None, est).is_err());
    }

    #[test]
    fn schemas_report_unknown_type() {
        assert!(Schema::from_cedarschema_str(SCHEMA).is_err());
        let json_schema = serde_json::json!({
            "": {
                "entityTypes": { "User": { "shape": { "type": "Record", "attributes": {
                    "v": { "type": "Extension", "name": "uint256" }
                } } } },
                "actions": {}
            }
        });
        let err = Schema::from_json_value(json_schema).unwrap_err();
        assert!(err.to_string().contains("unknown extension type"), "{err}");
    }

    /// Without the feature, a `uint256` escape in entity or context JSON
    /// names an unknown extension function, with or without a schema.
    #[test]
    fn entity_and_context_json_report_unknown_function() {
        use cedar_policy::{Context, Entities};
        let escape = serde_json::json!({ "__extn": { "fn": "uint256", "arg": "1" } });
        let err = Context::from_json_value(serde_json::json!({ "v": escape }), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("uint256"), "{err}");
        let err = Entities::from_json_value(
            serde_json::json!([{ "uid": { "type": "User", "id": "u" },
                                  "attrs": { "v": escape }, "parents": [] }]),
            None,
        )
        .unwrap_err();
        // the entity error names the function in its source
        use std::fmt::Write;
        let mut chain = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(e) = source {
            write!(chain, ": {e}").unwrap();
            source = e.source();
        }
        assert!(chain.contains("uint256"), "{chain}");
    }

    /// Without the feature, an entity type may still be called `uint256`.
    #[test]
    fn uint256_is_not_reserved() {
        let schema = Schema::from_cedarschema_str("entity uint256; entity User;")
            .unwrap()
            .0;
        let _ = Validator::new(schema);
    }
}
