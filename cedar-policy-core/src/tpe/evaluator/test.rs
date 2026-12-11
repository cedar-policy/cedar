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

use super::super::test_utils::*;
use crate::{
    ast::{Eid, EntityUID, Expr, Literal, Value},
    parser::parse_policyset,
    tpe::{
        self,
        entities::{PartialEntities, PartialEntity},
        request::PartialRequest,
        residual::Residual,
        value::{AttrState, PartialRecord},
    },
    validator::ValidatorSchema,
};
use insta::assert_snapshot;
use smol_str::SmolStr;
use std::collections::HashSet;
use std::sync::Arc;

#[track_caller]
fn schema(src: &str) -> ValidatorSchema {
    ValidatorSchema::from_cedarschema_str(src, crate::extensions::Extensions::all_available())
        .unwrap()
        .0
}

/// A request for `User::"alice"` performing `Action::"Read"` on `Document::"doc"`.
#[track_caller]
fn request(schema: &ValidatorSchema, context: Option<PartialRecord>) -> PartialRequest {
    PartialRequest::new(
        parse_partial_euid(r#"User::"alice""#),
        uid("Action", "Read"),
        parse_partial_euid(r#"Document::"doc""#),
        context,
        schema,
    )
    .expect("request should conform to the schema")
}

/// The schema parsed from `src`, and a [`request`] with an empty context.
#[track_caller]
fn env(src: &str) -> (ValidatorSchema, PartialRequest) {
    let schema = schema(src);
    let req = request(&schema, Some(PartialRecord::new()));
    (schema, req)
}

/// Build an [`EntityUID`] from a type and id.
fn uid(ty: &str, id: &str) -> EntityUID {
    EntityUID::from_components(ty.parse().unwrap(), Eid::new(id), None)
}

/// An entity with no ancestors, validated against `schema`.
#[track_caller]
fn entity(
    schema: &ValidatorSchema,
    ty: &str,
    id: &str,
    attrs: Option<PartialRecord>,
    tags: Option<PartialRecord>,
) -> PartialEntity {
    PartialEntity::new(uid(ty, id), attrs, Some(HashSet::new()), tags, schema)
        .expect("entity should conform to the schema")
}

/// An entity whose attributes and tags are known, but none are stated.
#[track_caller]
fn empty_entity(schema: &ValidatorSchema, ty: &str, id: &str) -> PartialEntity {
    entity(
        schema,
        ty,
        id,
        Some(PartialRecord::new()),
        Some(PartialRecord::new()),
    )
}

/// Partially evaluate the single policy in `policy` and return its residual.
#[track_caller]
fn residual(
    schema: &ValidatorSchema,
    req: &PartialRequest,
    entities: impl IntoIterator<Item = PartialEntity>,
    policy: &str,
) -> Residual {
    let policies = parse_policyset(policy).unwrap();
    let ents = PartialEntities::from_entities(entities.into_iter(), schema).unwrap();
    let response = tpe::is_authorized(&policies, req, &ents, schema).unwrap();
    let id = policies.static_policies().next().unwrap().id().clone();
    Arc::unwrap_or_clone(response.get_residual_policy(&id).unwrap().get_residual())
}

/// As [`residual`], pretty-printed as Cedar text.
#[track_caller]
fn eval_to_cedar(
    schema: &ValidatorSchema,
    req: &PartialRequest,
    entities: impl IntoIterator<Item = PartialEntity>,
    policy: &str,
) -> String {
    Expr::from(residual(schema, req, entities, policy)).to_string()
}

/// Wrap a condition in a `permit` policy.
fn permit_when(cond: &str) -> String {
    format!(r#"permit(principal, action, resource) when {{ {cond} }};"#)
}

/// A known literal value (`AttrState::Value`).
fn val(v: impl Into<Literal>) -> AttrState {
    AttrState::Value(Value::new(v.into(), None))
}

/// A known entity-uid value (`AttrState::Value`).
fn uid_val(ty: &str, id: &str) -> AttrState {
    AttrState::Value(Value::new(Literal::EntityUID(Arc::new(uid(ty, id))), None))
}

/// A partially known record attribute (`AttrState::PartialRecord`).
fn record(fields: impl IntoIterator<Item = (impl Into<SmolStr>, AttrState)>) -> AttrState {
    AttrState::PartialRecord(rec(fields))
}

/// A record attribute about which nothing is known beyond its declared type.
fn unknown_record() -> AttrState {
    AttrState::PartialRecord(PartialRecord::new())
}

/// A [`PartialRecord`] from (key, attribute) pairs.
fn rec(fields: impl IntoIterator<Item = (impl Into<SmolStr>, AttrState)>) -> PartialRecord {
    fields.into_iter().map(|(k, v)| (k.into(), v)).collect()
}

mod partial_attr_tests {
    use super::*;

    const SCHEMA: &str = r#"
        entity User { name: String, level: Long } tags String;
        entity Document { owner: User, public: Bool };
        action Read appliesTo { principal: User, resource: Document, context: {} };
    "#;

    /// Evaluate `cond` with `doc_attrs` as the attributes of `Document::"doc"` and `alice_tags` as
    /// the tags of `User::"alice"`.
    fn eval(
        doc_attrs: impl IntoIterator<Item = (&'static str, AttrState)>,
        alice_tags: impl IntoIterator<Item = (&'static str, AttrState)>,
        cond: &str,
    ) -> String {
        let (schema, req) = env(SCHEMA);
        let doc = entity(
            &schema,
            "Document",
            "doc",
            Some(rec(doc_attrs)),
            Some(PartialRecord::new()),
        );
        let alice = entity(
            &schema,
            "User",
            "alice",
            Some(rec([("name", val("Alice")), ("level", val(5))])),
            Some(rec(alice_tags)),
        );
        eval_to_cedar(&schema, &req, [doc, alice], &permit_when(cond))
    }

    fn owner() -> (&'static str, AttrState) {
        ("owner", uid_val("User", "alice"))
    }

    #[test]
    fn test_get_attr() {
        let cond = "resource.public";
        assert_snapshot!(eval([owner(), ("public", val(true))], [], cond), @"true");
        assert_snapshot!(
            eval([owner(), ("public", AttrState::Present)], [], cond),
            @r#"Document::"doc".public"#
        );
        assert_snapshot!(eval([owner()], [], cond), @r#"Document::"doc".public"#);
    }

    #[test]
    fn test_has_attr() {
        let cond = "resource has public";
        assert_snapshot!(eval([owner(), ("public", AttrState::Present)], [], cond), @"true");
        assert_snapshot!(eval([owner()], [], cond), @"true");
    }

    #[test]
    fn test_tag_has_and_get() {
        let cond = r#"principal.hasTag("role") && principal.getTag("role") == "admin""#;
        let eval = |tags: Vec<_>| eval([owner(), ("public", val(true))], tags, cond);
        assert_snapshot!(eval(vec![("role", val("admin"))]), @"true");
        assert_snapshot!(
            eval(vec![("role", AttrState::Present)]),
            @r#"User::"alice".getTag("role") == "admin""#
        );
        assert_snapshot!(eval(vec![("role", AttrState::Absent)]), @"false");
        assert_snapshot!(
            eval(vec![]),
            @r#"User::"alice".hasTag("role") && (User::"alice".getTag("role") == "admin")"#
        );
    }
}

mod nested_partial_attr_tests {
    use super::*;

    fn eval(meta: AttrState, cond: &str) -> String {
        let (schema, req) = env(r#"
            entity User;
            entity Document { meta: { title: String, rating: Long }, public: Bool };
            action Read appliesTo { principal: User, resource: Document, context: {} };
        "#);
        let doc = entity(
            &schema,
            "Document",
            "doc",
            Some(rec([("meta", meta), ("public", val(true))])),
            Some(PartialRecord::new()),
        );
        eval_to_cedar(
            &schema,
            &req,
            [doc, empty_entity(&schema, "User", "alice")],
            &permit_when(cond),
        )
    }

    /// `meta` with an unknown `title` and a known `rating`.
    fn unknown_title(rating: i64) -> AttrState {
        record([("title", AttrState::Present), ("rating", val(rating))])
    }

    fn known(title: &str) -> AttrState {
        record([("title", val(title)), ("rating", val(5))])
    }

    #[test]
    fn test_record_value_read_may_error() {
        // The record read is conservatively treated as possibly erroring, so `&& 1 == 2` is kept.
        assert_snapshot!(
            eval(unknown_title(5), r#"resource.meta == {title: "x", rating: 5} && 1 == 2"#),
            @r#"(Document::"doc".meta == {rating: 5, title: "x"}) && false"#
        );
    }

    #[test]
    fn test_title_eq() {
        let cond = r#"resource.meta.title == "My Doc""#;
        assert_snapshot!(eval(known("My Doc"), cond), @"true");
        assert_snapshot!(
            eval(unknown_title(5), cond),
            @r#"Document::"doc".meta.title == "My Doc""#
        );
    }

    #[test]
    fn test_has_title() {
        let cond = "resource.meta has title";
        assert_snapshot!(eval(unknown_title(5), cond), @"true");
        assert_snapshot!(eval(record([("rating", val(5))]), cond), @"true");
        assert_snapshot!(eval(AttrState::Present, cond), @"true");
    }

    #[test]
    fn test_mixed_known_and_unknown_fields() {
        assert_snapshot!(
            eval(
                unknown_title(5),
                r#"resource.meta.rating < 10 && resource.meta.title == "My Doc""#,
            ),
            @r#"Document::"doc".meta.title == "My Doc""#
        );
    }

    #[test]
    fn test_record_equality() {
        let cond = r#"resource.meta == {title: "My Doc", rating: 5}"#;
        assert_snapshot!(eval(known("My Doc"), cond), @"true");
        assert_snapshot!(eval(known("Other"), cond), @"false");
        assert_snapshot!(
            eval(unknown_title(6), cond),
            @r#"Document::"doc".meta == {rating: 5, title: "My Doc"}"#
        );
    }
}

mod partial_record_tag_tests {
    use super::*;

    fn eval(info: AttrState, cond: &str) -> String {
        let (schema, req) = env(r#"
            entity User tags { role: String, level: Long };
            entity Document;
            action Read appliesTo { principal: User, resource: Document, context: {} };
        "#);
        let alice = entity(
            &schema,
            "User",
            "alice",
            Some(PartialRecord::new()),
            Some(rec([("info", info)])),
        );
        eval_to_cedar(
            &schema,
            &req,
            [alice, empty_entity(&schema, "Document", "doc")],
            &permit_when(cond),
        )
    }

    #[test]
    fn test_get_role() {
        let cond = r#"principal.hasTag("info") && principal.getTag("info").role == "admin""#;
        assert_snapshot!(
            eval(record([("role", val("admin")), ("level", val(5))]), cond),
            @"true"
        );
        assert_snapshot!(
            eval(record([("role", AttrState::Present), ("level", val(5))]), cond),
            @r#"User::"alice".getTag("info").role == "admin""#
        );
        assert_snapshot!(
            eval(record([("level", val(5))]), cond),
            @r#"User::"alice".getTag("info").role == "admin""#
        );
    }

    #[test]
    fn test_known_sibling_resolves() {
        assert_snapshot!(
            eval(
                record([("role", AttrState::Present), ("level", val(5))]),
                r#"principal.hasTag("info") && principal.getTag("info").level < 10"#,
            ),
            @"true"
        );
    }
}

/// `User::"alice"` with a required `name` and an optional `nickname`.
mod optional_attr_tests {
    use super::*;

    /// Evaluate `cond` with `attrs` as the attributes of `User::"alice"`, or with her attributes
    /// unknown if `None`.
    fn eval(attrs: Option<PartialRecord>, cond: &str) -> String {
        let (schema, req) = env(r#"
            entity User { name: String, nickname?: String };
            entity Document;
            action Read appliesTo { principal: User, resource: Document, context: {} };
        "#);
        let alice = entity(&schema, "User", "alice", attrs, Some(PartialRecord::new()));
        eval_to_cedar(
            &schema,
            &req,
            [alice, empty_entity(&schema, "Document", "doc")],
            &permit_when(cond),
        )
    }

    /// Alice's attributes, with `nickname` in the given state, or omitted if `None`.
    fn nickname(nickname: Option<AttrState>) -> Option<PartialRecord> {
        let mut attrs = vec![("name", val("Alice"))];
        attrs.extend(nickname.map(|n| ("nickname", n)));
        Some(rec(attrs))
    }

    #[test]
    fn test_has() {
        let cond = "principal has nickname";
        assert_snapshot!(eval(nickname(Some(val("Ali"))), cond), @"true");
        assert_snapshot!(eval(nickname(Some(AttrState::Present)), cond), @"true");
        assert_snapshot!(eval(nickname(Some(AttrState::Absent)), cond), @"false");
        assert_snapshot!(eval(nickname(None), cond), @r#"User::"alice" has nickname"#);
        assert_snapshot!(eval(nickname(None), "principal has other"), @r#"false"#);
        assert_snapshot!(eval(nickname(None), "User::\"other\" has other"), @r#"false"#);
    }

    #[test]
    fn test_guarded() {
        let cond = r#"principal has nickname && principal.nickname == "Ali""#;
        assert_snapshot!(eval(nickname(Some(val("Ali"))), cond), @"true");
        assert_snapshot!(
            eval(nickname(Some(AttrState::Present)), cond),
            @r#"User::"alice".nickname == "Ali""#
        );
        assert_snapshot!(eval(nickname(Some(AttrState::Absent)), cond), @"false");
        assert_snapshot!(
            eval(nickname(None), cond),
            @r#"(User::"alice" has nickname) && (User::"alice".nickname == "Ali")"#
        );
    }

    /// A required attribute that is omitted, or whose entity's attributes are all unknown, still
    /// exists, so a guard on it folds away while its value stays unknown.
    #[test]
    fn test_required_attr_unstated() {
        let cond = r#"principal has name && principal.name == "Alice""#;
        assert_snapshot!(
            eval(Some(PartialRecord::new()), cond),
            @r#"User::"alice".name == "Alice""#
        );
        assert_snapshot!(eval(None, "principal has name"), @"true");
    }
}

mod nested_optional_attr_tests {
    use super::*;

    /// Evaluate `cond` with a `meta` whose `title` is known and whose `subtitle` is in the given
    /// state, or omitted if `None`.
    fn eval(subtitle: Option<AttrState>, cond: &str) -> String {
        let (schema, req) = env(r#"
            entity User;
            entity Document { meta: { title: String, subtitle?: String } };
            action Read appliesTo { principal: User, resource: Document, context: {} };
        "#);
        let mut meta = vec![("title", val("Doc"))];
        meta.extend(subtitle.map(|s| ("subtitle", s)));
        let doc = entity(
            &schema,
            "Document",
            "doc",
            Some(rec([("meta", record(meta))])),
            Some(PartialRecord::new()),
        );
        eval_to_cedar(
            &schema,
            &req,
            [doc, empty_entity(&schema, "User", "alice")],
            &permit_when(cond),
        )
    }

    #[test]
    fn test_has_subtitle() {
        let cond = "resource.meta has subtitle";
        assert_snapshot!(eval(Some(val("Sub")), cond), @"true");
        assert_snapshot!(eval(Some(AttrState::Present), cond), @"true");
        assert_snapshot!(eval(Some(AttrState::Absent), cond), @"false");
        assert_snapshot!(eval(None, cond), @r#"Document::"doc".meta has subtitle"#);
    }

    #[test]
    fn test_guarded_subtitle() {
        let cond = r#"resource.meta has subtitle && resource.meta.subtitle == "Sub""#;
        assert_snapshot!(eval(Some(val("Sub")), cond), @"true");
        assert_snapshot!(
            eval(Some(AttrState::Present), cond),
            @r#"Document::"doc".meta.subtitle == "Sub""#
        );
        assert_snapshot!(eval(Some(AttrState::Absent), cond), @"false");
        assert_snapshot!(
            eval(None, cond),
            @r#"(Document::"doc".meta has subtitle) && (Document::"doc".meta.subtitle == "Sub")"#
        );
    }
}

/// `e has a.b.c` reduces like `e has a && e.a has b && e.a.b has c`, stopping at the first step
/// that is `false` or undecided.
mod ext_has_attr_partial_attr_tests {
    use super::*;

    const SCHEMA: &str = r#"
        entity User;
        entity Leaf { value?: String };
        entity Document { meta: { inner?: { leaf?: String } }, link?: Leaf };
        action Read appliesTo { principal: User, resource: Document, context: {} };
    "#;

    /// Evaluate `cond` against a `Document::"doc"` whose `meta` is `meta` and `link` is `link`,
    /// with a `Leaf::"l"` whose `value` is `leaf` in the store unless `leaf` is `None`.
    fn eval(meta: AttrState, link: AttrState, leaf: Option<AttrState>, cond: &str) -> String {
        let (schema, req) = env(SCHEMA);
        let doc = entity(
            &schema,
            "Document",
            "doc",
            Some(rec([("meta", meta), ("link", link)])),
            Some(PartialRecord::new()),
        );
        let leaf =
            leaf.map(|value| entity(&schema, "Leaf", "l", Some(rec([("value", value)])), None));
        let alice = empty_entity(&schema, "User", "alice");
        eval_to_cedar(
            &schema,
            &req,
            [doc, alice].into_iter().chain(leaf),
            &permit_when(cond),
        )
    }

    #[test]
    fn nested_record_chain() {
        let eval = |meta| {
            eval(
                meta,
                AttrState::Absent,
                None,
                "resource has meta.inner.leaf",
            )
        };
        assert_snapshot!(eval(record([("inner", record([("leaf", val("x"))]))])), @"true");
        assert_snapshot!(eval(record([("inner", record([("leaf", AttrState::Present)]))])), @"true");
        assert_snapshot!(eval(record([("inner", record([("leaf", AttrState::Absent)]))])), @"false");
        assert_snapshot!(eval(record([("inner", AttrState::Absent)])), @"false");
        assert_snapshot!(
            eval(record([("inner", AttrState::Present)])),
            @r#"Document::"doc".meta.inner has leaf"#
        );
        assert_snapshot!(eval(unknown_record()), @r#"Document::"doc".meta has inner.leaf"#);
    }

    #[test]
    fn entity_chain() {
        let eval = |link, leaf| eval(unknown_record(), link, leaf, "resource has link.value");
        assert_snapshot!(eval(uid_val("Leaf", "l"), Some(val("v"))), @"true");
        assert_snapshot!(eval(uid_val("Leaf", "l"), Some(AttrState::Absent)), @"false");
        assert_snapshot!(eval(AttrState::Absent, Some(val("v"))), @"false");
        assert_snapshot!(eval(uid_val("Leaf", "l"), None), @r#"Leaf::"l" has value"#);
        assert_snapshot!(
            eval(AttrState::Present, Some(val("v"))),
            @r#"Document::"doc".link has value"#
        );
    }
}

mod context_tests {
    use super::*;

    fn eval(context: Option<PartialRecord>, cond: &str) -> String {
        let schema = schema(
            r#"
            entity User;
            entity Document;
            action Read appliesTo {
                principal: User,
                resource: Document,
                context: { level: Long, tag?: String }
            };
            "#,
        );
        let req = request(&schema, context);
        eval_to_cedar(
            &schema,
            &req,
            [
                empty_entity(&schema, "User", "alice"),
                empty_entity(&schema, "Document", "doc"),
            ],
            &permit_when(cond),
        )
    }

    fn ctx(fields: impl IntoIterator<Item = (&'static str, AttrState)>) -> Option<PartialRecord> {
        Some(rec(fields))
    }

    #[test]
    fn test_context_level() {
        let cond = "context.level < 10";
        assert_snapshot!(eval(ctx([("level", val(5))]), cond), @"true");
        assert_snapshot!(eval(None, cond), @"context.level < 10");
        assert_snapshot!(eval(ctx([("level", AttrState::Present)]), cond), @"context.level < 10");
    }

    #[test]
    fn test_context_optional_tag() {
        let cond = r#"context has tag && context.tag == "admin""#;
        assert_snapshot!(eval(ctx([("level", val(5)), ("tag", val("admin"))]), cond), @"true");
        assert_snapshot!(eval(ctx([("level", val(5)), ("tag", AttrState::Absent)]), cond), @"false");
        assert_snapshot!(
            eval(ctx([("level", val(5)), ("tag", AttrState::Present)]), cond),
            @r#"context.tag == "admin""#
        );
        assert_snapshot!(
            eval(ctx([("level", val(5))]), cond),
            @r#"(context has tag) && (context.tag == "admin")"#
        );
        assert_snapshot!(eval(None, cond), @r#"(context has tag) && (context.tag == "admin")"#);
    }
}

/// Interpreting a residual again with more entity data, as `is_authorized_batched` does.
mod iterated_eval_tests {
    use super::*;
    use crate::extensions::Extensions;
    use crate::tpe::Evaluator;

    const SCHEMA: &str = r#"
        entity Other { data: Long };
        entity User { meta: { other: Other, level: Long } };
        entity Document;
        action Read appliesTo { principal: User, resource: Document, context: {} };
    "#;

    /// `User::"alice"` with `meta.other` known and `meta.level` in the given state.
    fn alice(schema: &ValidatorSchema, level: AttrState) -> PartialEntity {
        entity(
            schema,
            "User",
            "alice",
            Some(rec([(
                "meta",
                record([("other", uid_val("Other", "o")), ("level", level)]),
            )])),
            Some(PartialRecord::new()),
        )
    }

    fn other(schema: &ValidatorSchema) -> PartialEntity {
        entity(
            schema,
            "Other",
            "o",
            Some(rec([("data", val(42))])),
            Some(PartialRecord::new()),
        )
    }

    /// Interpret `cond` against the `round1` entities, then interpret the resulting residual again
    /// against the `round2` entities. Each round's entities are built from the schema.
    #[track_caller]
    fn eval_twice(
        round1: impl FnOnce(&ValidatorSchema) -> Vec<PartialEntity>,
        round2: impl FnOnce(&ValidatorSchema) -> Vec<PartialEntity>,
        cond: &str,
    ) -> (String, String) {
        let (schema, req) = env(SCHEMA);
        let with_doc = |mut ents: Vec<PartialEntity>| {
            ents.push(empty_entity(&schema, "Document", "doc"));
            ents
        };
        let first = residual(&schema, &req, with_doc(round1(&schema)), &permit_when(cond));
        let ents2 =
            PartialEntities::from_entities(with_doc(round2(&schema)).into_iter(), &schema).unwrap();
        let second = Evaluator {
            request: &req,
            entities: &ents2,
            schema: &schema,
            extensions: Extensions::all_available(),
        }
        .interpret(&first);

        (
            Expr::from(first).to_string(),
            Expr::from(second).to_string(),
        )
    }

    #[test]
    fn test_access_through_record_value_reduces_on_later_round() {
        let (first, second) = eval_twice(
            |s| vec![alice(s, val(1))],
            |s| vec![alice(s, val(1)), other(s)],
            "principal.meta.other.data == 42",
        );
        assert_snapshot!(first, @r#"Other::"o".data == 42"#);
        assert_snapshot!(second, @"true");
    }

    #[test]
    fn test_record_value_base_arriving_late() {
        let (first, second) = eval_twice(
            |_| vec![],
            |s| vec![alice(s, val(1))],
            r#"principal.meta == {other: Other::"o", level: 1}"#,
        );
        assert_snapshot!(first, @r#"User::"alice".meta == {level: 1, other: Other::"o"}"#);
        assert_snapshot!(second, @"true");
    }

    #[test]
    fn test_record_value_snapshot_is_refreshed_with_fuller_data() {
        let (first, second) = eval_twice(
            |s| vec![alice(s, AttrState::Present)],
            |s| vec![alice(s, val(1)), other(s)],
            r#"principal.meta == {other: Other::"o", level: 1}"#,
        );
        assert_snapshot!(first, @r#"User::"alice".meta == {level: 1, other: Other::"o"}"#);
        assert_snapshot!(second, @"true");
    }

    /// Interpreting a residual again against the same entities changes nothing: the residual
    /// preserves every simplification the first round made.
    #[test]
    fn test_reinterpreting_with_same_entities_is_idempotent() {
        let same = |s: &ValidatorSchema| vec![alice(s, AttrState::Present)];
        let (first, second) = eval_twice(
            same,
            same,
            r#"principal.meta == {other: Other::"o", level: 1}"#,
        );
        assert_snapshot!(first, @r#"User::"alice".meta == {level: 1, other: Other::"o"}"#);
        assert_eq!(first, second);
        let (first, second) = eval_twice(same, same, "principal.meta.level == 1");
        assert_snapshot!(first, @r#"User::"alice".meta.level == 1"#);
        assert_eq!(first, second);
    }
}

/// A record can be partly known at one level and fully known at the next. The inner record must
/// still fold to a concrete value, which needs its declared type — so the resolved state has to
/// carry the type alongside a record-valued attribute, not just the record.
mod nested_concrete_record_tests {
    use super::*;

    #[track_caller]
    fn residual(cond: &str) -> Residual {
        let (schema, req) = env(r#"
            entity Other { data: Long };
            entity User { meta: { inner: { a: Long, b: Long }, other: Other, tag: String } };
            entity Document;
            action Read appliesTo { principal: User, resource: Document, context: {} };
        "#);
        let alice = entity(
            &schema,
            "User",
            "alice",
            Some(rec([(
                "meta",
                record([
                    ("inner", record([("a", val(1)), ("b", val(2))])),
                    ("other", uid_val("Other", "hidden")),
                    ("tag", AttrState::Present),
                ]),
            )])),
            Some(PartialRecord::new()),
        );
        let doc = empty_entity(&schema, "Document", "doc");
        super::residual(&schema, &req, [alice, doc], &permit_when(cond))
    }

    #[track_caller]
    fn eval(cond: &str) -> String {
        Expr::from(residual(cond)).to_string()
    }

    #[test]
    fn inner_record_folds_through_a_partial_outer_record() {
        assert_snapshot!(eval("principal.meta.inner == {a: 1, b: 2}"), @"true");
        assert_snapshot!(eval("principal.meta.inner.a == 1"), @"true");
        assert_snapshot!(
            eval(r#"principal.meta.tag == "x""#),
            @r#"User::"alice".meta.tag == "x""#
        );
    }

    /// Only uids the residual dereferences are reported.
    #[test]
    fn literal_uids() {
        let uids = |cond| {
            let mut uids: Vec<String> = residual(cond)
                .all_literal_uids()
                .iter()
                .map(|u| u.to_string())
                .collect();
            uids.sort();
            uids.join(", ")
        };
        assert_snapshot!(uids("principal.meta.other.data == 1"), @r#"Other::"hidden""#);
        assert_snapshot!(
            uids(r#"principal.meta == {inner: {a: 1, b: 2}, other: Other::"visible", tag: "x"}"#),
            @r#"Other::"visible", User::"alice""#
        );
    }
}
