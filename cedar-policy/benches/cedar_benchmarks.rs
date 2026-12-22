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
#![allow(clippy::unwrap_used, reason = "benchmarking")]
#![allow(clippy::expect_used, reason = "benchmarking")]

use std::{collections::HashMap, hint::black_box, str::FromStr};

use cedar_policy::{
    Authorizer, Context, Entities, EntityId, EntityTypeName, EntityUid, Policy, PolicyId,
    PolicySet, Request, RestrictedExpression, SlotId, Template,
};

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};

pub fn criterion_benchmark(c: &mut Criterion) {
    let auth = Authorizer::new();

    let mut multiple_policies = PolicySet::from_str(
        r#"
        forbid(principal,action,resource)
        when{ context has suspicion };

        permit(
            principal == Account::"jane",
            action,
            resource == Album::"jane_vacation"
        );
    "#,
    )
    .unwrap();

    let single_policy = Policy::from_str(
        r#"
        permit(
            principal == User::"alice",
            action == Action::"view",
            resource == Photo::"VacationPhoto94.jpg"
        );"#,
    )
    .unwrap()
    .new_id("single_policy".parse().unwrap());

    multiple_policies.add(single_policy).unwrap();

    let entity_json = r#"
    [
        {
            "uid": { "type" : "User", "id": "alice"},
            "attrs": {},
            "parents": [ { "__entity" : {"type": "UserGroup", "id": "jane_friends"}} ]
        },
        {
            "uid": {"type": "UserGroup", "id": "jane_friends"},
            "attrs": {},
            "parents": []
        },
        {
            "uid": {"type": "Action", "id": "view"},
            "attrs": {},
            "parents": []
        },
        {
            "uid": {"type": "Photo", "id": "VacationPhoto94.jpg"},
            "attrs": {},
            "parents": [ { "__entity": {"type": "Album", "id": "jane_vacation"}} ]
        },
        {
            "uid": {"type": "Album", "id": "jane_vacation"},
            "attrs": {},
            "parents": [ { "__entity" : {"type": "Account", "id": "jane"}} ]
        },
        {
            "uid": {"type": "Account", "id": "jane"},
            "attrs": {},
            "parents": []
        }
    ]
    "#;

    let entities = Entities::from_json_str(entity_json, None).unwrap();

    // Set up request entity refs
    let principal = EntityUid::from_type_name_and_id(
        EntityTypeName::from_str("User").unwrap(),
        EntityId::from_str("alice").unwrap(),
    );
    let action = EntityUid::from_type_name_and_id(
        EntityTypeName::from_str("Action").unwrap(),
        EntityId::from_str("view").unwrap(),
    );
    let resource = EntityUid::from_type_name_and_id(
        EntityTypeName::from_str("Photo").unwrap(),
        EntityId::from_str("VacationPhoto94.jpg").unwrap(),
    );

    let context = vec![
        (
            "host_os".to_string(),
            RestrictedExpression::from_str(r#""Windows 10""#).unwrap(),
        ),
        (
            "suspicion".to_string(),
            RestrictedExpression::from_str("4").unwrap(),
        ),
    ];

    let request_a = Request::new(
        principal.clone(),
        action.clone(),
        resource.clone(),
        Context::from_pairs(context.clone()).expect("no duplicate keys in this context"),
        None,
    )
    .unwrap();

    c.bench_function("request_new", |b| {
        b.iter(|| {
            Request::new(
                black_box(principal.clone()),
                black_box(action.clone()),
                black_box(resource.clone()),
                black_box(
                    Context::from_pairs(context.clone())
                        .expect("no duplicate keys in this context"),
                ),
                None,
            )
            .unwrap()
        })
    });

    c.bench_function("is_authorized", |b| {
        b.iter(|| {
            auth.is_authorized(
                black_box(&request_a),
                black_box(&multiple_policies),
                black_box(&entities),
            )
        })
    });
}

fn policy_source(principal: &str, bytes: usize) -> String {
    // Keep the padding inside the statement so PolicySet retains it too.
    let prefix = format!("permit({principal}, //");
    let suffix = "\naction, resource);";
    let padding = "x".repeat(bytes - prefix.len() - suffix.len());
    format!("{prefix}{padding}{suffix}")
}

fn cached_policies(c: &mut Criterion) {
    const POLICY_COUNT: usize = 50;
    let mut group = c.benchmark_group("cached_policies");
    for bytes in [100, 2000, 65536] {
        let text = policy_source("principal", bytes);
        let template_text = policy_source("principal == ?principal", bytes);
        let set_source = std::iter::repeat_n(text.as_str(), POLICY_COUNT)
            .collect::<Vec<_>>()
            .join("\n");
        let policies: Vec<_> = (0..POLICY_COUNT)
            .map(|i| Policy::parse(Some(PolicyId::new(format!("p{i}"))), &text).unwrap())
            .collect();
        let policy = policies.first().unwrap();
        let template = Template::parse(None, &template_text).unwrap();

        group.bench_function(format!("policy_clone/{bytes}"), |b| {
            b.iter(|| black_box(policy).clone())
        });
        group.bench_function(format!("template_clone/{bytes}"), |b| {
            b.iter(|| black_box(&template).clone())
        });
        group.bench_function(format!("policy_parse/{bytes}"), |b| {
            b.iter(|| Policy::parse(None, black_box(text.as_str())).unwrap())
        });
        group.bench_function(format!("template_parse/{bytes}"), |b| {
            b.iter(|| Template::parse(None, black_box(template_text.as_str())).unwrap())
        });
        group.bench_function(format!("policy_set_parse/{bytes}"), |b| {
            b.iter(|| black_box(set_source.as_str()).parse::<PolicySet>().unwrap())
        });
        group.bench_function(format!("from_policies/{bytes}"), |b| {
            b.iter(|| PolicySet::from_policies(black_box(&policies).iter().cloned()).unwrap())
        });
    }
    group.finish();
}

fn linked_policies(c: &mut Criterion) {
    let mut group = c.benchmark_group("linked_policies");
    let template_id = PolicyId::new("policy0");
    let link_id = PolicyId::new("link");
    let bindings = HashMap::from([(
        SlotId::principal(),
        r#"User::"alice""#.parse::<EntityUid>().unwrap(),
    )]);
    for bytes in [100, 2000, 65536] {
        let source = policy_source("principal == ?principal", bytes);
        let set: PolicySet = source.parse().unwrap();
        let mut linked = set.clone();
        linked
            .link(template_id.clone(), link_id.clone(), bindings.clone())
            .unwrap();
        let policy = linked.policy(&link_id).unwrap();
        group.bench_function(format!("linked_policy_clone/{bytes}"), |b| {
            b.iter(|| black_box(policy).clone())
        });

        let mut merged_text = set.clone();
        merged_text.merge(&source.parse().unwrap(), false).unwrap();
        let json = set.template(&template_id).unwrap().to_json().unwrap();
        let mut other = PolicySet::new();
        other
            .add_template(Template::from_json(Some(template_id.clone()), json).unwrap())
            .unwrap();
        let mut merged_json = set.clone();
        merged_json.merge(&other, false).unwrap();
        for (name, input) in [
            ("template_link", set),
            ("link_after_text_merge", merged_text),
            ("link_after_json_merge", merged_json),
        ] {
            group.bench_function(format!("{name}/{bytes}"), |b| {
                // Prepare a fresh set and bindings and drop the result outside the timed loop.
                b.iter_batched(
                    || {
                        (
                            input.clone(),
                            template_id.clone(),
                            link_id.clone(),
                            bindings.clone(),
                        )
                    },
                    |(mut set, template, link, values)| {
                        set.link(template, link, values).unwrap();
                        set
                    },
                    BatchSize::LargeInput,
                )
            });
        }
    }
    group.finish();
}

criterion_group!(
    benches,
    criterion_benchmark,
    cached_policies,
    linked_policies
);
criterion_main!(benches);
