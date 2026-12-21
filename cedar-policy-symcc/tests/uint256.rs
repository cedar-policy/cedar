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

//! Tests SymCC on the experimental `uint256` extension: encoding, literal
//! folding, verdicts, and counterexamples replayed through the evaluator.

#![cfg(feature = "uint256")]
#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test helpers"
)]

mod utils;

use cedar_policy::{Authorizer, Decision, EvalResult, Policy, PolicySet, Schema, Validator};
use cedar_policy_symcc::{
    solver::{LocalSolver, Solver, WriterSolver},
    CedarSymCompiler, Env,
};
use num_bigint::BigUint;

use crate::utils::{
    assert_always_allows, assert_does_not_always_allow, assert_does_not_imply, assert_equivalent,
    assert_implies, assert_never_errors_ok, assert_never_matches, assert_never_matches_ok,
    Environments, Pathway,
};

/// 2^128 in hex, the smallest value that does not fit in a `u128`
const TWO_POW_128: &str = "0x100000000000000000000000000000000";
/// 2^127 in hex
const TWO_POW_127: &str = "0x80000000000000000000000000000000";

fn sample_schema() -> Schema {
    utils::schema_from_cedarstr(
        r#"
        entity User;
        entity Thing;
        action View appliesTo {
          principal: [User],
          resource: [Thing],
          context: {
            x: uint256,
            y: uint256,
            n: Long,
            opt?: { inner?: { cap: uint256 } },
          }
        };
    "#,
    )
}

fn env_for_sample_schema(schema: &Schema) -> Environments<'_> {
    Environments::new(schema, "User", "Action::\"View\"", "Thing")
}

fn pset(src: &str) -> PolicySet {
    utils::pset_from_text(src, &Validator::new(sample_schema()))
}

fn compiler() -> CedarSymCompiler<LocalSolver> {
    CedarSymCompiler::new(LocalSolver::cvc5().unwrap()).unwrap()
}

/// Comparisons between literals fold at compile time; ordering is numeric
/// and spelling-independent.
#[tokio::test]
async fn literal_comparisons_fold() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let mut compiler = compiler();
    let max = format!("0x{}", "f".repeat(64));
    for cond in [
        r#"uint256("1") < uint256("2")"#.to_string(),
        r#"uint256("10") == uint256("0x0a")"#.to_string(),
        r#"uint256("007") <= uint256("7")"#.to_string(),
        format!(r#"uint256("{max}") > uint256("{TWO_POW_128}")"#),
        format!(r#"uint256("{TWO_POW_128}") >= uint256("{TWO_POW_127}")"#),
        format!(r#"uint256("{TWO_POW_127}") != uint256("0")"#),
    ] {
        let p = pset(&format!(
            "permit(principal, action, resource) when {{ {cond} }};"
        ));
        assert_always_allows(&mut compiler, &p, &envs).await;
    }
}

/// The SMT-LIB script declares the RFC's datatype and uses unsigned
/// comparisons only. A literal compared with `<=` folds to its bitvector;
/// one compared with `==` is encoded as a `Uint256` datatype value.
#[tokio::test]
async fn encoding_uses_unsigned_bitvector_256() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let p = pset(
        r#"permit(principal, action, resource) when { context.x < context.y && context.x <= uint256("5") && context.y != uint256("6") };"#,
    );
    let mut compiler = CedarSymCompiler::new(WriterSolver {
        w: Vec::<u8>::new(),
    })
    .unwrap();
    let cset = envs.compile_policies(&p);
    let _ = compiler.check_always_allows_opt(&cset).await;
    let script = String::from_utf8(compiler.solver().w.clone()).unwrap();
    assert!(
        script.contains("(Uint256 (uint256Val (_ BitVec 256)))"),
        "{script}"
    );
    assert!(script.contains("bvult"), "{script}");
    assert!(script.contains("bvule"), "{script}");
    assert!(
        script.contains("(_ bv5 256)") && !script.contains("(Uint256 (_ bv5 256))"),
        "{script}"
    );
    assert!(script.contains("(Uint256 (_ bv6 256))"), "{script}");
    assert!(
        !script.contains("bvslt") && !script.contains("bvsle"),
        "{script}"
    );
}

#[tokio::test]
async fn order_verdicts() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let mut compiler = compiler();
    let lt = pset(r#"permit(principal, action, resource) when { context.x < context.y };"#);
    let le = pset(r#"permit(principal, action, resource) when { context.x <= context.y };"#);
    let ne = pset(r#"permit(principal, action, resource) when { context.x != context.y };"#);
    // x < y implies x <= y and x != y, but not conversely
    assert_implies(&mut compiler, &lt, &le, &envs).await;
    assert_implies(&mut compiler, &lt, &ne, &envs).await;
    assert_does_not_imply(&mut compiler, &le, &lt, &envs).await;
    // 0 is the minimum and 2^256-1 the maximum: no wrap-around
    let min = pset(r#"permit(principal, action, resource) when { context.x >= uint256("0") };"#);
    assert_always_allows(&mut compiler, &min, &envs).await;
    let max = pset(&format!(
        r#"permit(principal, action, resource) when {{ context.x <= uint256("0x{}") }};"#,
        "f".repeat(64)
    ));
    assert_always_allows(&mut compiler, &max, &envs).await;
    // unsigned, not signed: values with the top bit set are large
    let top_bit = pset(&format!(
        r#"permit(principal, action, resource) when {{ context.x < uint256("0x8{}") }};"#,
        "0".repeat(63)
    ));
    assert_does_not_always_allow(&mut compiler, &top_bit, &envs).await;
}

/// Counterexamples for thresholds at or above 2^128 and inside [2^127, 2^128)
/// (the ranges a `u128`-based `#b`/`#x` parser mis-decodes) decode to the exact
/// value, for both compilers: on the decoded request the evaluator reports the
/// forbid as the determining policy with no errors (a Deny alone would also
/// come from a forbid that does not match), and the decoded `context.x` lies in
/// the range the condition requires.
#[tokio::test]
async fn wide_counterexamples_replay_through_the_evaluator() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let mut compiler = compiler();
    let two_pow = |n: u32| BigUint::from(1u8) << n;
    let max_minus_1 = format!("0x{}e", "f".repeat(63));
    let cap = format!("0x1{}", "0".repeat(60)); // 2^240
    let cases: [(String, Box<dyn Fn(&BigUint) -> bool>); 4] = [
        (
            format!(r#"context.x > uint256("{TWO_POW_128}")"#),
            Box::new(|x| *x > two_pow(128)),
        ),
        (
            format!(
                r#"context.x >= uint256("{TWO_POW_127}") && context.x < uint256("{TWO_POW_128}")"#
            ),
            Box::new(|x| two_pow(127) <= *x && *x < two_pow(128)),
        ),
        (
            format!(r#"context.x > uint256("{max_minus_1}")"#),
            Box::new(|x| *x == two_pow(256) - 1u8),
        ),
        (
            format!(
                r#"context has opt && context.opt has inner && context.x > context.opt.inner.cap && context.opt.inner.cap > uint256("{cap}")"#
            ),
            Box::new(|x| *x > two_pow(240) + 1u8),
        ),
    ];
    for (cond, holds) in cases {
        let policy = forbid(&cond);
        let never = assert_never_matches_ok(&mut compiler, &policy, &envs, Pathway::Both).await;
        assert!(!never, "{cond}: the policy can match");
        assert!(
            assert_never_errors_ok(&mut compiler, &policy, &envs, Pathway::Both).await,
            "{cond}"
        );
        for env in forbid_witnesses(&mut compiler, &policy, &envs).await {
            assert_forbid_witness(&policy, &env, |c| holds(&x_of(c)));
        }
    }
}

/// Strict validation rejects `uint256` against `Long`, even under `==`, so
/// symcc only ever sees same-typed comparisons.
#[test]
fn mixed_equality_is_rejected_before_symcc() {
    use std::str::FromStr;
    let validator = Validator::new(sample_schema());
    for cond in [
        "context.x == context.n",
        "context.x < context.n",
        "context.x == 1",
    ] {
        let ps = PolicySet::from_str(&format!(
            "permit(principal, action, resource) when {{ {cond} }};"
        ))
        .unwrap();
        assert!(
            !validator
                .validate(&ps, cedar_policy::ValidationMode::Strict)
                .validation_passed(),
            "{cond}"
        );
    }
}

/// 2^255, the top bit of a 256-bit word, in hex
fn two_pow_255() -> String {
    format!("0x8{}", "0".repeat(63))
}

/// 2^255 - 1 in hex
fn two_pow_255_minus_1() -> String {
    format!("0x7{}", "f".repeat(63))
}

/// 2^256 - 1 in hex
fn max_value() -> String {
    format!("0x{}", "f".repeat(64))
}

fn big(s: &str) -> BigUint {
    match s.strip_prefix("0x") {
        Some(hex) => BigUint::parse_bytes(hex.as_bytes(), 16).unwrap(),
        None => BigUint::parse_bytes(s.as_bytes(), 10).unwrap(),
    }
}

/// The value of a `uint256` result, read from its display form `uint256("<digits>")`.
fn uint256_value(v: &EvalResult) -> BigUint {
    let EvalResult::ExtensionValue(s) = v else {
        panic!("expected a uint256 value, got {v:?}")
    };
    let digits = s
        .strip_prefix("uint256(\"")
        .and_then(|s| s.strip_suffix("\")"))
        .unwrap_or_else(|| panic!("expected a uint256 value, got {s}"));
    big(digits)
}

/// Counterexamples to `never_matches` for a forbid policy, one from each
/// compiler, computed separately (unlike `Pathway::Both`, which requires the
/// two models to be identical where distinct witnesses would be valid).
#[expect(
    deprecated,
    reason = "the unoptimized compiler, checked separately, is one of the two pathways under test"
)]
async fn forbid_witnesses<S: Solver>(
    compiler: &mut CedarSymCompiler<S>,
    policy: &Policy,
    envs: &Environments<'_>,
) -> [Env; 2] {
    let typed =
        cedar_policy_symcc::WellTypedPolicy::from_policy(policy, &envs.req_env, envs.schema)
            .unwrap();
    let unopt = compiler
        .check_never_matches_with_counterexample(&typed, &envs.symenv)
        .await
        .unwrap()
        .expect("the unoptimized compiler finds a counterexample");
    let opt = compiler
        .check_never_matches_with_counterexample_opt(&envs.compile_policy(policy))
        .await
        .unwrap()
        .expect("the optimized compiler finds a counterexample");
    [unopt, opt]
}

/// Checks a counterexample independently of the compilers: the evaluator,
/// on the decoded request, reports the forbid as a determining policy with no
/// evaluation errors, and `holds` accepts the decoded context.
fn assert_forbid_witness(
    policy: &Policy,
    env: &Env,
    holds: impl Fn(&cedar_policy::Context) -> bool,
) {
    let pset = PolicySet::from_policies([policy.clone()]).unwrap();
    let resp = Authorizer::new().is_authorized(&env.request, &pset, &env.entities);
    assert_eq!(resp.decision(), Decision::Deny, "{policy}");
    assert_eq!(
        resp.diagnostics().reason().collect::<Vec<_>>(),
        vec![policy.id()],
        "the forbid must determine the decision: {policy}"
    );
    assert_eq!(resp.diagnostics().errors().count(), 0, "{policy}");
    let context = env.request.context().expect("a concrete context");
    assert!(holds(context), "{policy}: witness {context:?}");
}

fn forbid(cond: &str) -> Policy {
    pset(&format!(
        "forbid(principal, action, resource) when {{ {cond} }};"
    ))
    .policies()
    .next()
    .unwrap()
    .clone()
}

fn x_of(context: &cedar_policy::Context) -> BigUint {
    uint256_value(&context.get("x").expect("context.x"))
}

/// Zero has several spellings, all accepted by both parsers: literal folding
/// in both compilers, and a zero-valued model decoded, converted to a Cedar
/// value and symbolized again (`assert_never_matches_ok` re-checks the
/// counterexample through `SymEnv::from_concrete_env`).
#[tokio::test]
async fn zero_spellings_through_both_compilers_and_back() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let mut compiler = compiler();
    let folded = pset(
        r#"permit(principal, action, resource) when { uint256("0") == uint256("000") && uint256("0x00") == uint256("0") && uint256("0x0") <= uint256("00") };"#,
    );
    assert_always_allows(&mut compiler, &folded, &envs).await;
    for zero in ["0", "000", "0x00"] {
        let policy = forbid(&format!(r#"context.x <= uint256("{zero}")"#));
        assert!(!assert_never_matches_ok(&mut compiler, &policy, &envs, Pathway::Both).await);
        for env in forbid_witnesses(&mut compiler, &policy, &envs).await {
            assert_forbid_witness(&policy, &env, |c| x_of(c) == BigUint::ZERO);
        }
    }
}

/// Both sides of the 256-bit sign boundary 2^255 and the maximum value, with
/// expected results computed independently of the compilers.
#[tokio::test]
async fn sign_boundary_and_maximum() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let mut compiler = compiler();
    let (top, below, max) = (two_pow_255(), two_pow_255_minus_1(), max_value());
    for cond in [
        format!(r#"uint256("{top}") > uint256("{below}")"#),
        format!(r#"uint256("{below}") < uint256("{top}")"#),
        format!(r#"uint256("{max}") > uint256("{top}")"#),
        format!(r#"uint256("{max}") >= uint256("{max}")"#),
        format!(r#"uint256("{below}") > uint256("1")"#),
    ] {
        let p = pset(&format!(
            "permit(principal, action, resource) when {{ {cond} }};"
        ));
        assert_always_allows(&mut compiler, &p, &envs).await;
    }
    let cases: [(String, Box<dyn Fn(&BigUint) -> bool>); 4] = [
        (
            format!(r#"context.x >= uint256("{top}")"#),
            Box::new(|x| *x >= big(&two_pow_255())),
        ),
        (
            format!(
                r#"context.x < uint256("{top}") && context.x > uint256("{below}") || context.x == uint256("{below}")"#
            ),
            Box::new(|x| *x == big(&two_pow_255_minus_1())),
        ),
        (
            format!(r#"context.x == uint256("{max}")"#),
            Box::new(|x| *x == big(&max_value())),
        ),
        (
            format!(
                r#"context.x > uint256("{below}") && context.y < uint256("{top}") && context.x < context.y"#
            ),
            Box::new(|_| false),
        ),
    ];
    for (cond, holds) in &cases[..3] {
        let policy = forbid(cond);
        for env in forbid_witnesses(&mut compiler, &policy, &envs).await {
            assert_forbid_witness(&policy, &env, |c| holds(&x_of(c)));
        }
    }
    // x > 2^255-1 and y < 2^255 leave no room for x < y
    let (cond, _) = &cases[3];
    assert_never_matches(&mut compiler, &forbid(cond), &envs).await;
    assert_never_matches(
        &mut compiler,
        &forbid(&format!(r#"context.x > uint256("{max}")"#)),
        &envs,
    )
    .await;
    // x >= 2^255 is the same as x > 2^255-1, symbolically
    let ge = pset(&format!(
        r#"permit(principal, action, resource) when {{ context.x >= uint256("{top}") }};"#
    ));
    let gt = pset(&format!(
        r#"permit(principal, action, resource) when {{ context.x > uint256("{below}") }};"#
    ));
    assert_equivalent(&mut compiler, &ge, &gt, &envs).await;
}

/// Equality of a symbolic value is by value, whatever the literal's spelling.
#[tokio::test]
async fn symbolic_equality_across_spellings() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let mut compiler = compiler();
    let eq = |lit: &str| {
        pset(&format!(
            r#"permit(principal, action, resource) when {{ context.x == uint256("{lit}") }};"#
        ))
    };
    assert_equivalent(&mut compiler, &eq("255"), &eq("0xff"), &envs).await;
    assert_equivalent(&mut compiler, &eq("0xFF"), &eq("000255"), &envs).await;
}

fn collections_schema() -> Schema {
    utils::schema_from_cedarstr(
        r#"
        entity User;
        entity Thing;
        action View appliesTo {
          principal: [User],
          resource: [Thing],
          context: {
            s: Set<uint256>,
            r?: { a: uint256, b?: Set<uint256> },
          }
        };
    "#,
    )
}

/// Models with `uint256` values inside sets (including the empty set) and
/// nested optional records decode, convert to Cedar values and symbolize
/// again.
#[tokio::test]
async fn sets_and_nested_records_round_trip() {
    let schema = collections_schema();
    let envs = Environments::new(&schema, "User", "Action::\"View\"", "Thing");
    let validator = Validator::new(schema.clone());
    let mut compiler = compiler();
    let wide = format!("0x1{}", "0".repeat(50));
    let cases: [(String, Box<dyn Fn(&cedar_policy::Context) -> bool>); 3] = [
        (
            format!(r#"context.s.contains(uint256("{wide}"))"#),
            Box::new(|c| {
                let Some(EvalResult::Set(s)) = c.get("s") else {
                    panic!("context.s")
                };
                let found = s
                    .iter()
                    .any(|v| uint256_value(v) == big(&format!("0x1{}", "0".repeat(50))));
                found
            }),
        ),
        (
            "context.s.isEmpty()".to_string(),
            Box::new(|c| matches!(c.get("s"), Some(EvalResult::Set(s)) if s.is_empty())),
        ),
        (
            format!(
                r#"context has r && context.r has b && context.r.b.contains(context.r.a) && context.r.a > uint256("{wide}")"#
            ),
            Box::new(|c| {
                let Some(EvalResult::Record(r)) = c.get("r") else {
                    panic!("context.r")
                };
                let a = uint256_value(r.get("a").expect("r.a"));
                let Some(EvalResult::Set(b)) = r.get("b") else {
                    panic!("r.b")
                };
                let found = b.iter().any(|v| uint256_value(v) == a);
                found && a > big(&format!("0x1{}", "0".repeat(50)))
            }),
        ),
    ];
    for (cond, holds) in &cases {
        let policy = utils::pset_from_text(
            &format!("forbid(principal, action, resource) when {{ {cond} }};"),
            &validator,
        )
        .policies()
        .next()
        .unwrap()
        .clone();
        assert!(
            !assert_never_matches_ok(&mut compiler, &policy, &envs, Pathway::UnoptOnly).await,
            "{cond}"
        );
        for env in forbid_witnesses(&mut compiler, &policy, &envs).await {
            assert_forbid_witness(&policy, &env, holds);
        }
    }
}

/// Negative control for `assert_forbid_witness`: a predicate the witness does
/// not satisfy is caught.
#[tokio::test]
#[should_panic(expected = "witness")]
async fn witness_check_rejects_a_wrong_predicate() {
    let schema = sample_schema();
    let envs = env_for_sample_schema(&schema);
    let mut compiler = compiler();
    let policy = forbid(r#"context.x <= uint256("0")"#);
    let [env, _] = forbid_witnesses(&mut compiler, &policy, &envs).await;
    assert_forbid_witness(&policy, &env, |c| x_of(c) == BigUint::from(1u8));
}
