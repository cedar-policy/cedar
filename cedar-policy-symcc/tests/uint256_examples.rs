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

//! Tests SymCC on the `uint256` example policies in `data/uint256-examples`
//! and their `Long` twins, and on two generated families whose verdicts are
//! known by construction. The `Long` cases run without the `uint256`
//! feature, so the twins stay comparable on every build.

#![expect(clippy::unwrap_used, reason = "test helpers")]

mod uint256_complex_transfer;
mod utils;

use uint256_complex_transfer as complex;

use cedar_policy::{Effect, PolicySet, ValidationMode, Validator};
use cedar_policy_symcc::{solver::LocalSolver, CedarSymCompiler};
use num_bigint::BigUint;

use crate::utils::{
    assert_always_allows_ok, assert_always_denies_ok, assert_disjoint, assert_disjoint_ok,
    assert_does_not_always_deny, assert_does_not_imply, assert_equivalent, assert_equivalent_ok,
    assert_implies, assert_implies_ok, assert_never_errors, assert_never_errors_ok,
    assert_not_equivalent, Environments, Pathway,
};

/// Runs the same battery of queries as `cedar_examples.rs`: each query must
/// succeed, agree between the two compilers, and produce counterexamples the
/// evaluator confirms.
async fn run_battery(policy_set_src: &str, schema_src: &str) {
    let schema = utils::schema_from_cedarstr(schema_src);
    let validator = Validator::new(schema.clone());
    let pset = utils::pset_from_text(policy_set_src, &validator);
    let mut compiler = CedarSymCompiler::new(LocalSolver::cvc5().unwrap()).unwrap();
    let envs = Environments::get_all_from_schema(validator.schema());
    assert!(!envs.is_empty());

    for env in &envs {
        assert_always_allows_ok(&mut compiler, &pset, env, Pathway::Both).await;
        assert_always_denies_ok(&mut compiler, &pset, env, Pathway::Both).await;
        assert_implies(&mut compiler, &pset, &pset, env).await;
        assert_equivalent(&mut compiler, &pset, &pset, env).await;

        for policy1 in pset.policies() {
            let pset1 = PolicySet::from_policies(std::iter::once(policy1.clone())).unwrap();
            assert_never_errors_ok(&mut compiler, policy1, env, Pathway::Both).await;
            assert_always_allows_ok(&mut compiler, &pset1, env, Pathway::Both).await;
            assert_always_denies_ok(&mut compiler, &pset1, env, Pathway::Both).await;

            for policy2 in pset.policies() {
                let pset2 = PolicySet::from_policies(std::iter::once(policy2.clone())).unwrap();
                assert_implies_ok(&mut compiler, &pset1, &pset2, env, Pathway::Both).await;
                assert_equivalent_ok(&mut compiler, &pset1, &pset2, env, Pathway::Both).await;
                assert_disjoint_ok(&mut compiler, &pset1, &pset2, env, Pathway::Both).await;
            }
        }
    }
}

#[cfg(feature = "uint256")]
#[tokio::test]
async fn basic_transfer() {
    run_battery(
        include_str!("data/uint256-examples/basic_transfer/policies.cedar"),
        include_str!("data/uint256-examples/basic_transfer/policies.cedarschema"),
    )
    .await;
}

#[tokio::test]
async fn basic_transfer_long() {
    run_battery(
        include_str!("data/uint256-examples/basic_transfer_long/policies.cedar"),
        include_str!("data/uint256-examples/basic_transfer_long/policies.cedarschema"),
    )
    .await;
}

/// The amount type a generated family uses.
#[derive(Debug, Clone, Copy)]
enum AmountType {
    #[cfg_attr(
        not(feature = "uint256"),
        expect(dead_code, reason = "feature-gated tests")
    )]
    Uint256,
    Long,
}

impl AmountType {
    /// The Cedar schema type name.
    fn schema_type(self) -> &'static str {
        match self {
            Self::Uint256 => "uint256",
            Self::Long => "Long",
        }
    }

    /// Threshold `T_i`: `i * 2^200 + 7` as a `uint256` hex literal (too wide
    /// for 128 bits, so counterexamples must decode wide values), or
    /// `i * 10^15` as a `Long` literal. Both are increasing and non-negative.
    fn threshold(self, i: usize) -> String {
        match self {
            Self::Uint256 => {
                let t = (BigUint::from(i) << 200u32) + 7u8;
                format!(r#"uint256("0x{t:x}")"#)
            }
            Self::Long => (i as u64 * 1_000_000_000_000_000).to_string(),
        }
    }
}

const PRINCIPAL_AND_RESOURCE: &str = "entity U;";

fn permit(cond: &str) -> String {
    format!("permit(principal, action, resource) when {{ {cond} }};\n")
}

fn pset(src: &str, validator: &Validator) -> PolicySet {
    utils::pset_from_text(src, validator)
}

/// Family `L`: `k` literal threshold bands `T_i <= value < T_(i+1)`, one
/// permit each. It models a tiered limit table, each band a range of amounts
/// some rule allows, and asks what an author asks when merging the bands:
///
/// - `implies(P, Q)` and `equivalent(P, Q)` hold, where `Q` is the single band
///   `T_1 <= value < T_(k+1)`: the bands are adjacent, so they tile it;
/// - `disjoint(E, O)` holds for the even and odd bands (`k >= 2`): no two
///   bands overlap;
/// - `implies(Q', P)` fails for `Q' = value < T_(k+1)`: take `value < T_1`;
/// - `always_denies(P)` fails, with a counterexample of at least `T_1`.
///
/// For `uint256`, `T_i = i * 2^200 + 7` (too wide for 128 bits). With `k = 2`
/// the generated sets are exactly:
///
/// ```cedar
/// // P; O is its first policy, E its second
/// permit(principal, action, resource) when { context.tx.value >= uint256("0x100000000000000000000000000000000000000000000000007") && context.tx.value < uint256("0x200000000000000000000000000000000000000000000000007") };
/// permit(principal, action, resource) when { context.tx.value >= uint256("0x200000000000000000000000000000000000000000000000007") && context.tx.value < uint256("0x300000000000000000000000000000000000000000000000007") };
/// // Q
/// permit(principal, action, resource) when { context.tx.value >= uint256("0x100000000000000000000000000000000000000000000000007") && context.tx.value < uint256("0x300000000000000000000000000000000000000000000000007") };
/// // Q'
/// permit(principal, action, resource) when { context.tx.value < uint256("0x300000000000000000000000000000000000000000000000007") };
/// ```
///
/// The `Long` version declares `value: Long` and uses `T_i = i * 10^15`, e.g.
/// `context.tx.value >= 1000000000000000 && context.tx.value < 2000000000000000`;
/// the verdicts are the same.
async fn family_l(ty: AmountType, k: usize) {
    let schema = utils::schema_from_cedarstr(&format!(
        "{PRINCIPAL_AND_RESOURCE} action a appliesTo {{ principal: U, resource: U, context: {{ tx: {{ value: {} }} }} }};",
        ty.schema_type()
    ));
    let validator = Validator::new(schema.clone());
    let envs = Environments::new(&schema, "U", r#"Action::"a""#, "U");
    let band = |i: usize| {
        permit(&format!(
            "context.tx.value >= {} && context.tx.value < {}",
            ty.threshold(i),
            ty.threshold(i + 1)
        ))
    };
    let p: String = (1..=k).map(band).collect();
    let even: String = (1..=k).filter(|i| i % 2 == 0).map(band).collect();
    let odd: String = (1..=k).filter(|i| i % 2 == 1).map(band).collect();
    let q = permit(&format!(
        "context.tx.value >= {} && context.tx.value < {}",
        ty.threshold(1),
        ty.threshold(k + 1)
    ));
    let q_prime = permit(&format!("context.tx.value < {}", ty.threshold(k + 1)));
    let (p, q, q_prime) = (
        pset(&p, &validator),
        pset(&q, &validator),
        pset(&q_prime, &validator),
    );

    let mut compiler = CedarSymCompiler::new(LocalSolver::cvc5().unwrap()).unwrap();
    assert_implies(&mut compiler, &p, &q, &envs).await;
    assert_equivalent(&mut compiler, &p, &q, &envs).await;
    if k >= 2 {
        let (even, odd) = (pset(&even, &validator), pset(&odd, &validator));
        assert_disjoint(&mut compiler, &even, &odd, &envs).await;
    }
    assert_does_not_imply(&mut compiler, &q_prime, &p, &envs).await;
    assert_not_equivalent(&mut compiler, &q_prime, &p, &envs).await;
    assert_does_not_always_deny(&mut compiler, &p, &envs).await;
}

/// Family `C`: a chain of `k` optional nested attributes, each read behind two
/// `has` guards, with `value <= t1.cap <= ... <= tk.cap`. It models a transfer
/// through `k` optional limit tiers, each capped by the next, and exercises
/// optional attributes next to comparisons.
///
/// - `implies(P, Q)` holds for `Q = value <= tk.cap`: `P` requires every tier
///   and `<=` is transitive;
/// - `implies(Q, P)` fails: `Q` allows a request where `t1` is absent;
/// - `always_denies(P)` fails.
///
/// With `k = 2` and `uint256` the schema is
/// `entity U; action a appliesTo { principal: U, resource: U, context: { tx: { value: uint256 }, tiers: { t1?: { cap?: uint256 }, t2?: { cap?: uint256 } } } };`
/// and the generated sets are exactly:
///
/// ```cedar
/// // P
/// permit(principal, action, resource) when { context.tiers has t1 && context.tiers.t1 has cap && context.tiers has t2 && context.tiers.t2 has cap && context.tx.value <= context.tiers.t1.cap && context.tiers.t1.cap <= context.tiers.t2.cap };
/// // Q
/// permit(principal, action, resource) when { context.tiers has t2 && context.tiers.t2 has cap && context.tx.value <= context.tiers.t2.cap };
/// ```
///
/// The `Long` version declares `value` and every `cap` as `Long`; the policies
/// are the same text and the verdicts the same.
async fn family_c(ty: AmountType, k: usize) {
    let tiers: Vec<String> = (1..=k)
        .map(|i| format!("t{i}?: {{ cap?: {} }}", ty.schema_type()))
        .collect();
    let schema = utils::schema_from_cedarstr(&format!(
        "{PRINCIPAL_AND_RESOURCE} action a appliesTo {{ principal: U, resource: U, context: {{ tx: {{ value: {} }}, tiers: {{ {} }} }} }};",
        ty.schema_type(),
        tiers.join(", ")
    ));
    let validator = Validator::new(schema.clone());
    let envs = Environments::new(&schema, "U", r#"Action::"a""#, "U");
    let guard = |i: usize| format!("context.tiers has t{i} && context.tiers.t{i} has cap");
    let cap = |i: usize| format!("context.tiers.t{i}.cap");
    let guards: Vec<String> = (1..=k).map(guard).collect();
    let chain: Vec<String> = (1..k)
        .map(|i| format!("{} <= {}", cap(i), cap(i + 1)))
        .collect();
    let p = permit(&format!(
        "{} && context.tx.value <= {}{}{}",
        guards.join(" && "),
        cap(1),
        if chain.is_empty() { "" } else { " && " },
        chain.join(" && ")
    ));
    let q = permit(&format!("{} && context.tx.value <= {}", guard(k), cap(k)));
    let (p, q) = (pset(&p, &validator), pset(&q, &validator));

    let mut compiler = CedarSymCompiler::new(LocalSolver::cvc5().unwrap()).unwrap();
    assert_implies(&mut compiler, &p, &q, &envs).await;
    assert_does_not_imply(&mut compiler, &q, &p, &envs).await;
    assert_does_not_always_deny(&mut compiler, &p, &envs).await;
}

/// Chain lengths for family `C`. Larger chains (`k = 16`, 47 conjuncts) overflow
/// the default 2 MiB test-thread stack in debug builds, for the `Long` twin as
/// well; the benchmark harness runs them in release mode.
const FAMILY_C_SIZES: [usize; 3] = [2, 4, 8];

/// Band counts for family `L`.
const FAMILY_L_SIZES: [usize; 3] = [1, 4, 16];

#[tokio::test]
async fn family_l_long() {
    for k in FAMILY_L_SIZES {
        family_l(AmountType::Long, k).await;
    }
}

#[tokio::test]
async fn family_c_long() {
    for k in FAMILY_C_SIZES {
        family_c(AmountType::Long, k).await;
    }
}

#[cfg(feature = "uint256")]
#[tokio::test]
async fn family_l_uint256() {
    for k in FAMILY_L_SIZES {
        family_l(AmountType::Uint256, k).await;
    }
}

#[cfg(feature = "uint256")]
#[tokio::test]
async fn family_c_uint256() {
    for k in FAMILY_C_SIZES {
        family_c(AmountType::Uint256, k).await;
    }
}

/// Parses a generated set and checks strict validation.
fn complex_pset(policies: &str, validator: &Validator) -> PolicySet {
    let pset = complex::policy_set(policies).unwrap();
    let res = validator.validate(&pset, ValidationMode::Strict);
    assert!(res.validation_passed(), "{res:?}");
    pset
}

/// Runs the set queries: the set-level queries and the three diffs with
/// their expected verdicts. It also asks `never_errors` and `always_denies`
/// of each policy alone (all but the per-user permits beyond the first four,
/// which share one shape): for a permit the answer is no and its
/// counterexample is replayed through the authorizer; a forbid alone
/// trivially always denies.
async fn complex_transfer_queries(set: &complex::Generated) {
    let schema = utils::schema_from_cedarstr(&set.schema);
    let validator = Validator::new(schema.clone());
    let v1 = complex_pset(&set.policies, &validator);
    let envs = Environments::new(&schema, "User", r#"Action::"transfer""#, "Account");
    // `LocalSolver::cvc5()` passes `--tlimit=60000`, a wall-clock limit for the
    // whole cvc5 process, so each group of queries gets its own process to
    // stay well within it
    let fresh = || CedarSymCompiler::new(LocalSolver::cvc5().unwrap()).unwrap();
    let mut compiler = fresh();

    assert_does_not_always_deny(&mut compiler, &v1, &envs).await;
    assert!(!assert_always_allows_ok(&mut compiler, &v1, &envs, Pathway::Both).await);
    let sampled = v1.policies().filter(|p| {
        let id = p.id().to_string();
        !id.starts_with("user.") || id.as_str() < "user.user0004"
    });
    for p in sampled {
        assert_never_errors(&mut compiler, p, &envs).await;
        let single = PolicySet::from_policies(std::iter::once(p.clone())).unwrap();
        let denies = assert_always_denies_ok(&mut compiler, &single, &envs, Pathway::Both).await;
        assert_eq!(
            denies,
            p.effect() == Effect::Forbid,
            "{}: always_denies",
            p.id()
        );
    }
    for diff in &set.diffs {
        let v2 = complex_pset(&diff.policies, &validator);
        let name = format!("{} {}", set.name, diff.name);
        let fwd = assert_implies_ok(&mut fresh(), &v1, &v2, &envs, Pathway::Both).await;
        let back = assert_implies_ok(&mut fresh(), &v2, &v1, &envs, Pathway::Both).await;
        let eqv = assert_equivalent_ok(&mut fresh(), &v1, &v2, &envs, Pathway::Both).await;
        assert_eq!(fwd, diff.v1_implies_v2, "{name}: implies(v1, v2)");
        assert_eq!(back, diff.v2_implies_v1, "{name}: implies(v2, v1)");
        assert_eq!(eqv, diff.equivalent(), "{name}: equivalent(v1, v2)");
    }
}

/// The smallest set, in both variants, with the per-policy queries.
async fn complex_transfer_smallest(ty: complex::AmountType) {
    for variant in [complex::Variant::Base, complex::Variant::Mixed] {
        complex_transfer_queries(&complex::generate(ty, variant, complex::SIZES[0])).await;
    }
}

#[tokio::test]
async fn complex_transfer_long() {
    complex_transfer_smallest(complex::AmountType::Long).await;
}

#[cfg(feature = "uint256")]
#[tokio::test]
async fn complex_transfer_uint256() {
    complex_transfer_smallest(complex::AmountType::Uint256).await;
}

/// The committed 500-line sets (`data/uint256-examples/complex_transfer*`) are
/// exactly what the generator produces. To regenerate them after changing
/// the generator, run this test with `UINT256_COMPLEX_TRANSFER_UPDATE=1`.
#[test]
fn complex_transfer_files_match_generator() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/uint256-examples");
    for (ty, sub) in [
        (complex::AmountType::Uint256, "complex_transfer"),
        (complex::AmountType::Long, "complex_transfer_long"),
    ] {
        let set = complex::generate(ty, complex::Variant::Base, 500);
        // whole policies, so a little over the target; the Long version has
        // the same policies plus its `>= 0` guard lines
        if ty == complex::AmountType::Uint256 {
            assert!((500..550).contains(&set.lines()), "{}", set.lines());
        }
        let files = [
            ("policies.cedar", set.policies.clone()),
            ("policies.cedarschema", set.schema.clone()),
        ];
        for (file, expected) in files {
            let path = dir.join(sub).join(file);
            if std::env::var_os("UINT256_COMPLEX_TRANSFER_UPDATE").is_some() {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, &expected).unwrap();
            }
            let committed = std::fs::read_to_string(&path).unwrap();
            assert!(
                committed == expected,
                "{} differs from the generator; regenerate with UINT256_COMPLEX_TRANSFER_UPDATE=1",
                path.display()
            );
        }
    }
}

/// The example in the header of `uint256_complex_transfer/mod.rs` is what the
/// generator produces: every policy of the example is in the generated set.
#[test]
fn complex_transfer_doc_example_matches_generator() {
    let doc = include_str!("uint256_complex_transfer/mod.rs");
    let (_, rest) = doc.split_once("//! ```cedar\n").unwrap();
    let (block, _) = rest.split_once("//! ```\n").unwrap();
    let example: String = block
        .lines()
        .map(|l| l.trim_start_matches("//!"))
        .flat_map(|l| [l.strip_prefix(' ').unwrap_or(l), "\n"])
        .collect();
    let set = complex::generate(complex::AmountType::Uint256, complex::Variant::Base, 500);
    for policy in example.split_inclusive("};\n") {
        assert!(set.policies.contains(policy), "not generated:\n{policy}");
    }
}
