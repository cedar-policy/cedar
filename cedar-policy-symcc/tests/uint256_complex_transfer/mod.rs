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

//! A deterministic generator for the `complex_transfer` policy sets: transfers
//! between accounts of several groups, built from a table of assets x roles x
//! tiers, with the size (in lines of policy text) as a knob.
//!
//! Every set has a `uint256` and a `Long` version that are paired: the same
//! constants, all within the `Long` range, and in the `Long` version a
//! `>= 0` guard before the first use of every amount-typed expression of a
//! policy, so the `Long` amounts a permit allows are non-negative, as the
//! `uint256` ones are. Two gaps remain, and no expected verdict depends on
//! them: in a forbid the guard narrows what is forbidden, so `Long` also
//! allows some requests with a negative threshold (the diffs keep the two
//! override forbids, and the added forbid's guard is implied by its lower
//! bound); and token ids in sets are not guarded.
//!
//! The unlimited-allowance sentinel is the largest value of each type
//! (`2^256 - 1` and `2^63 - 1`): in both versions, every value compares `<=`
//! to it.
//!
//! A set holds:
//! - two forbid overrides (a frozen principal; a value above the account's
//!   approval threshold without a granted second approval);
//! - per-user permits, one line each, scoped to one user and one group
//!   (`resource in Group::"..."`) with a per-user literal limit: the static
//!   equivalent of a template linked once per user (symcc does not compile
//!   template-linked policies);
//! - per-asset, per-role, per-tier permits: a literal tier band on the
//!   transfer value, plus variable-to-variable limit, allowance and fee
//!   checks, and in the upper tiers a cap read behind a chain of 4 to 6 `has`
//!   checks over optional nested records;
//! - per-asset token-id permits gated by sets of token ids (`contains`,
//!   `containsAny`, `containsAll`).
//!
//! The `Mixed` variant adds `decimal`, `datetime`, `ipaddr` and `Long`
//! conditions to the tier permits.
//!
//! Three edits of each set (`diffs`) have verdicts known by construction:
//! one tier band narrowed, one band split into two equivalent bands, and one
//! forbid added.
//!
//! One generated policy of each kind, from the committed 500-line `uint256`
//! set (`data/uint256-examples/complex_transfer`); a tier permit of tier 2 or
//! 3 also reads a cap behind a chain of `has` checks, as in tier 2 here:
//!
//! ```cedar
//! @id("forbid.unapproved")
//! forbid (principal, action == Action::"transfer", resource)
//! when {
//!   context.tx.value > resource.limits.approvalThreshold &&
//!   !(context has approval && context.approval.granted)
//! };
//! @id("user.user0001") permit (principal == User::"user0001", action == Action::"transfer", resource in Group::"group1") when { context.tx.value <= uint256("200000000000000") && context.tx.value <= resource.limits.perTransfer && context.fee.max <= principal.feeCap };
//! @id("tier.asset00.role0.t2")
//! permit (principal, action == Action::"transfer", resource)
//! when {
//!   resource.asset == "asset00" &&
//!   principal.role == "role0" &&
//!   context.tx.value >= uint256("10000000000000000") &&
//!   context.tx.value < uint256("100000000000000000") &&
//!   context.tx.value <= resource.limits.perTransfer &&
//!   context has route &&
//!   context.route has hop1 &&
//!   context.route.hop1 has hop2 &&
//!   context.route.hop1.hop2 has hop3 &&
//!   context.route.hop1.hop2.hop3 has hop4 &&
//!   context.route.hop1.hop2.hop3.hop4 has cap &&
//!   context.tx.value <= context.route.hop1.hop2.hop3.hop4.cap
//! };
//! @id("tokens.asset00.series")
//! permit (principal, action == Action::"transfer", resource)
//! when {
//!   resource.asset == "asset00" &&
//!   principal.role == "holder" &&
//!   context.tx.tokenIds.containsAny([uint256("1"), uint256("2"), uint256("3")]) &&
//!   resource.allowedTokenIds.containsAll(context.tx.tokenIds)
//! };
//! ```
//!
//! The `Long` version has plain literals (`10000000000000000`) and a
//! `>= 0` line before the first use of each amount, such as
//! `context.tx.value >= 0 &&` and `resource.limits.perTransfer >= 0 &&`.
//! A test (`complex_transfer_doc_example_matches_generator` in
//! `uint256_examples.rs`) checks that these policies are in the committed set.
//!
//! This module uses only `std` and `cedar_policy`, so the out-of-tree
//! benchmark harness can include it as is.

use cedar_policy::{PolicyId, PolicySet};
use std::str::FromStr;

/// The amount type of a generated set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountType {
    Uint256,
    Long,
}

/// Whether the tier permits also use other extension types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Base,
    Mixed,
}

/// Target sizes, in lines of policy text. The query tests run the first;
/// an out-of-tree benchmark runs them all.
pub const SIZES: [usize; 4] = [100, 250, 500, 1000];

/// Number of roles and tiers per asset.
const ROLES: usize = 3;
const TIERS: usize = 4;
/// Tier bounds: tier `t` is `[TIER_BOUNDS[t], TIER_BOUNDS[t + 1])`.
const TIER_BOUNDS: [u64; TIERS + 1] = [
    0,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
];
/// Groups the per-user permits are scoped to.
const GROUPS: usize = 8;
/// The edited bounds of the diffs: tier 1 narrowed to end here, and tier 2
/// split here. Both lie strictly inside their band.
const NARROWED_TIER1_END: u64 = 5_000_000_000_000_000;
const TIER2_SPLIT: u64 = 30_000_000_000_000_000;

impl AmountType {
    pub fn name(self) -> &'static str {
        match self {
            Self::Uint256 => "uint256",
            Self::Long => "long",
        }
    }

    fn schema_type(self) -> &'static str {
        match self {
            Self::Uint256 => "uint256",
            Self::Long => "Long",
        }
    }

    /// A literal of this type for `v`, which is within the `Long` range.
    fn lit(self, v: u64) -> String {
        match self {
            Self::Uint256 => format!(r#"uint256("{v}")"#),
            Self::Long => v.to_string(),
        }
    }

    /// The largest value of the type: the unlimited-allowance sentinel.
    fn max(self) -> String {
        match self {
            Self::Uint256 => {
                r#"uint256("115792089237316195423570985008687907853269984665640564039457584007913129639935")"#
                    .to_string()
            }
            Self::Long => i64::MAX.to_string(),
        }
    }
}

/// An edited set whose relation to the original is known by construction.
#[derive(Debug, Clone)]
pub struct Diff {
    pub name: &'static str,
    pub policies: String,
    /// Expected `implies(v1, v2)`
    pub v1_implies_v2: bool,
    /// Expected `implies(v2, v1)`
    pub v2_implies_v1: bool,
}

impl Diff {
    /// Expected `equivalent(v1, v2)`
    pub fn equivalent(&self) -> bool {
        self.v1_implies_v2 && self.v2_implies_v1
    }
}

/// A generated set: schema, policy text and diffs.
#[derive(Debug, Clone)]
pub struct Generated {
    pub name: String,
    pub schema: String,
    pub policies: String,
    pub diffs: Vec<Diff>,
}

impl Generated {
    /// Lines of policy text.
    pub fn lines(&self) -> usize {
        self.policies.lines().count()
    }
}

/// Parses `policies` and names every policy after its `@id` annotation (the
/// parser numbers them otherwise).
pub fn policy_set(policies: &str) -> Result<PolicySet, String> {
    let parsed = PolicySet::from_str(policies).map_err(|e| e.to_string())?;
    let mut pset = PolicySet::new();
    for p in parsed.policies() {
        let id = p.annotation("id").ok_or("a generated policy has no @id")?;
        pset.add(p.new_id(PolicyId::new(id)))
            .map_err(|e| e.to_string())?;
    }
    Ok(pset)
}

/// One conjunct of a policy condition and the amount-typed expressions it
/// reads, which the `Long` version guards with `>= 0` before their first use.
struct Conj {
    text: String,
    amounts: Vec<String>,
}

fn conj(text: impl Into<String>, amounts: &[&str]) -> Conj {
    Conj {
        text: text.into(),
        amounts: amounts.iter().map(|s| s.to_string()).collect(),
    }
}

/// Renders one policy: `head` is the effect and scope line; the condition is
/// one conjunct per line.
fn policy(ty: AmountType, id: &str, head: &str, conjs: &[Conj]) -> String {
    let mut lines = vec![];
    let mut guarded: Vec<&str> = vec![];
    for c in conjs {
        if ty == AmountType::Long {
            for a in &c.amounts {
                if !guarded.contains(&a.as_str()) {
                    guarded.push(a);
                    lines.push(format!("{a} >= 0"));
                }
            }
        }
        lines.push(c.text.clone());
    }
    format!(
        "@id(\"{id}\")\n{head}\nwhen {{\n  {}\n}};\n\n",
        lines.join(" &&\n  ")
    )
}

const VALUE: &str = "context.tx.value";
const PER_TRANSFER: &str = "resource.limits.perTransfer";
const REMAINING: &str = "context.allowance.remaining";
const MAX_FEE: &str = "context.fee.max";
const PRIORITY_FEE: &str = "context.fee.priority";
const FEE_CAP: &str = "principal.feeCap";
const DAILY: &str = "principal.dailyLimit";
const APPROVAL_THRESHOLD: &str = "resource.limits.approvalThreshold";
const TOKEN_ID: &str = "context.tx.tokenId";

fn schema(ty: AmountType, variant: Variant) -> String {
    let a = ty.schema_type();
    let mixed = match variant {
        Variant::Base => String::new(),
        Variant::Mixed => {
            "    feeRate: decimal,\n    now: datetime,\n    sourceIp: ipaddr,\n    approvals: Long,\n"
                .to_string()
        }
    };
    format!(
        "\
// complex_transfer schema ({a} amounts)
entity Group;
entity User in [Group] {{
  role: String,
  frozen: Bool,
  feeCap: {a},
  dailyLimit: {a},
}};
entity Account in [Group] {{
  asset: String,
  allowedTokenIds: Set<{a}>,
  limits: {{ perTransfer: {a}, approvalThreshold: {a} }},
}};
action transfer appliesTo {{
  principal: User,
  resource: Account,
  context: {{
    tx: {{ value: {a}, tokenId: {a}, tokenIds: Set<{a}> }},
    allowance: {{ remaining: {a} }},
    fee: {{ max: {a}, priority: {a} }},
    approval?: {{ granted: Bool }},
    route?: {{
      hop1?: {{
        cap?: {a},
        hop2?: {{
          cap?: {a},
          hop3?: {{ cap?: {a}, hop4?: {{ cap?: {a} }} }},
        }},
      }},
    }},
{mixed}  }},
}};
"
    )
}

/// The `has` chain reaching `context.route.hop1...hop<hops>.cap` (`hops + 2`
/// checks) and the path of that cap.
fn route_cap(hops: usize) -> (String, String) {
    let mut checks = vec!["context has route".to_string()];
    let mut path = "context.route".to_string();
    for h in 1..=hops {
        checks.push(format!("{path} has hop{h}"));
        path = format!("{path}.hop{h}");
    }
    checks.push(format!("{path} has cap"));
    (checks.join(" &&\n  "), format!("{path}.cap"))
}

fn forbids(ty: AmountType) -> String {
    policy(
        ty,
        "forbid.frozen",
        "forbid (principal, action, resource)",
        &[conj("principal.frozen", &[])],
    ) + &policy(
        ty,
        "forbid.unapproved",
        "forbid (principal, action == Action::\"transfer\", resource)",
        &[
            conj(
                format!("{VALUE} > {APPROVAL_THRESHOLD}"),
                &[VALUE, APPROVAL_THRESHOLD],
            ),
            conj("!(context has approval && context.approval.granted)", &[]),
        ],
    )
}

/// The per-user permit of user `i`, on one line: transfers into the accounts of
/// one group, up to a per-user limit, within the account's per-transfer
/// limit and the user's fee cap.
fn user_permit(ty: AmountType, i: usize) -> String {
    let conjs = [
        conj(
            format!(
                "{VALUE} <= {}",
                ty.lit((i as u64 + 1) * 100_000_000_000_000)
            ),
            &[VALUE],
        ),
        conj(format!("{VALUE} <= {PER_TRANSFER}"), &[PER_TRANSFER]),
        conj(format!("{MAX_FEE} <= {FEE_CAP}"), &[MAX_FEE, FEE_CAP]),
    ];
    let mut parts = vec![];
    for c in &conjs {
        if ty == AmountType::Long {
            parts.extend(c.amounts.iter().map(|a| format!("{a} >= 0")));
        }
        parts.push(c.text.clone());
    }
    format!(
        "@id(\"user.user{i:04}\") permit (principal == User::\"user{i:04}\", action == Action::\"transfer\", resource in Group::\"group{}\") when {{ {} }};
",
        i % GROUPS,
        parts.join(" && ")
    )
}

fn asset(a: usize) -> String {
    format!("asset{a:02}")
}

/// The tier permit for (asset, role, tier), with the band `[lo, hi)` (the
/// tier's band unless a diff edits it) and an id suffix.
#[expect(clippy::too_many_arguments, reason = "one parameter per table axis")]
fn tier_permit(
    ty: AmountType,
    variant: Variant,
    a: usize,
    r: usize,
    t: usize,
    lo: u64,
    hi: u64,
    suffix: &str,
) -> String {
    let mut cs = vec![
        conj(format!("resource.asset == \"{}\"", asset(a)), &[]),
        conj(format!("principal.role == \"role{r}\""), &[]),
        conj(format!("{VALUE} >= {}", ty.lit(lo)), &[VALUE]),
        conj(format!("{VALUE} < {}", ty.lit(hi)), &[]),
        conj(format!("{VALUE} <= {PER_TRANSFER}"), &[PER_TRANSFER]),
    ];
    let allowance = conj(
        format!("({REMAINING} == {} || {VALUE} <= {REMAINING})", ty.max()),
        &[REMAINING],
    );
    match t {
        0 => {
            cs.push(allowance);
            cs.push(conj(format!("{MAX_FEE} <= {FEE_CAP}"), &[MAX_FEE, FEE_CAP]));
        }
        1 => {
            cs.push(allowance);
            cs.push(conj(format!("{MAX_FEE} <= {FEE_CAP}"), &[MAX_FEE, FEE_CAP]));
            cs.push(conj(
                format!("{PRIORITY_FEE} <= {MAX_FEE}"),
                &[PRIORITY_FEE],
            ));
        }
        _ => {
            // 2, 3 or 4 hops: 4, 5 or 6 `has` checks
            let (chain, cap) = route_cap(2 + (a * ROLES + r + t) % 3);
            cs.push(conj(chain, &[]));
            cs.push(conj(format!("{VALUE} <= {cap}"), &[&cap]));
            if t == 3 {
                cs.push(allowance);
                cs.push(conj(format!("{VALUE} <= {DAILY}"), &[DAILY]));
            }
        }
    }
    if variant == Variant::Mixed {
        cs.push(conj(
            "context.feeRate.lessThanOrEqual(decimal(\"0.0500\"))",
            &[],
        ));
        cs.push(conj("context.now < datetime(\"2027-01-01\")", &[]));
        cs.push(conj("context.sourceIp.isInRange(ip(\"10.0.0.0/8\"))", &[]));
        cs.push(conj(format!("context.approvals >= {}", 1 + t), &[]));
    }
    policy(
        ty,
        &format!("tier.{}.role{r}.t{t}{suffix}", asset(a)),
        "permit (principal, action == Action::\"transfer\", resource)",
        &cs,
    )
}

fn token_permits(ty: AmountType, a: usize) -> String {
    let base = a as u64 * 100;
    let series: Vec<String> = (1..=3).map(|i| ty.lit(base + i)).collect();
    policy(
        ty,
        &format!("tokens.{}.allowlist", asset(a)),
        "permit (principal, action == Action::\"transfer\", resource)",
        &[
            conj(format!("resource.asset == \"{}\"", asset(a)), &[]),
            conj("principal.role == \"holder\"", &[]),
            conj(
                format!("resource.allowedTokenIds.contains({TOKEN_ID})"),
                &[TOKEN_ID],
            ),
            conj(format!("{MAX_FEE} <= {FEE_CAP}"), &[MAX_FEE, FEE_CAP]),
        ],
    ) + &policy(
        ty,
        &format!("tokens.{}.series", asset(a)),
        "permit (principal, action == Action::\"transfer\", resource)",
        &[
            conj(format!("resource.asset == \"{}\"", asset(a)), &[]),
            conj("principal.role == \"holder\"", &[]),
            conj(
                format!("context.tx.tokenIds.containsAny([{}])", series.join(", ")),
                &[],
            ),
            conj(
                "resource.allowedTokenIds.containsAll(context.tx.tokenIds)",
                &[],
            ),
        ],
    )
}

/// How a diff edits the set.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Edit {
    None,
    /// Tier 1 of (asset 0, role 0) ends at `NARROWED_TIER1_END` instead.
    Narrow,
    /// Tier 2 of (asset 0, role 0) is split at `TIER2_SPLIT`.
    Split,
    /// A forbid on part of tier 1 of (asset 0, role 0).
    AddForbid,
}

/// The policy text, stopping at the first policy boundary at or after `size`
/// lines of the `uint256` base set, so that both types and every edit hold
/// the same policies.
fn policies(ty: AmountType, variant: Variant, size: usize, edit: Edit) -> String {
    let header = format!(
        "// complex_transfer: {} amounts, about {size} lines (generated by\n\
         // cedar-policy-symcc/tests/uint256_complex_transfer/mod.rs; do not edit\n         // by hand)\n\n",
        ty.schema_type()
    );
    // two in five lines are per-user permits
    let users: String = (0..size * 2 / 5).map(|i| user_permit(ty, i)).collect();
    let mut out = header + &forbids(ty) + &users + "\n";
    let count = |s: &str| s.lines().count();
    // the base set's length decides where to stop, so edits keep the same
    // policies and only change the targeted ones
    let mut base_len = count(&out) - count(&forbids(ty)) + count(&forbids(AmountType::Uint256));
    'table: for a in 0.. {
        for r in 0..ROLES {
            for (t, (&lo, &hi)) in TIER_BOUNDS.iter().zip(&TIER_BOUNDS[1..]).enumerate() {
                if base_len >= size {
                    break 'table;
                }
                let p = tier_permit(ty, variant, a, r, t, lo, hi, "");
                base_len += count(&tier_permit(
                    AmountType::Uint256,
                    variant,
                    a,
                    r,
                    t,
                    lo,
                    hi,
                    "",
                ));
                let target = a == 0 && r == 0;
                match edit {
                    Edit::Narrow if target && t == 1 => {
                        out += &tier_permit(ty, variant, a, r, t, lo, NARROWED_TIER1_END, "");
                    }
                    Edit::Split if target && t == 2 => {
                        out += &tier_permit(ty, variant, a, r, t, lo, TIER2_SPLIT, "");
                        out += &tier_permit(ty, variant, a, r, t, TIER2_SPLIT, hi, ".split");
                    }
                    _ => out += &p,
                }
            }
        }
        if base_len >= size {
            break;
        }
        base_len += count(&token_permits(AmountType::Uint256, a));
        out += &token_permits(ty, a);
    }
    if edit == Edit::AddForbid {
        out += &policy(
            ty,
            "forbid.asset00.role0.review",
            "forbid (principal, action == Action::\"transfer\", resource)",
            &[
                conj(format!("resource.asset == \"{}\"", asset(0)), &[]),
                conj("principal.role == \"role0\"", &[]),
                conj(
                    format!("{VALUE} >= {}", ty.lit(NARROWED_TIER1_END)),
                    &[VALUE],
                ),
                conj(format!("{VALUE} < {}", ty.lit(TIER_BOUNDS[2])), &[]),
            ],
        );
    }
    out
}

/// Generates the set of about `size` lines.
pub fn generate(ty: AmountType, variant: Variant, size: usize) -> Generated {
    let name = format!(
        "complex_transfer_{}_{}_{size}",
        match variant {
            Variant::Base => "base",
            Variant::Mixed => "mixed",
        },
        ty.name()
    );
    let diffs = vec![
        // v2 allows a subset of v1: the narrowed band loses
        // [NARROWED_TIER1_END, TIER_BOUNDS[2]) for users without a per-user
        // permit
        Diff {
            name: "narrow",
            policies: policies(ty, variant, size, Edit::Narrow),
            v1_implies_v2: false,
            v2_implies_v1: true,
        },
        // the two halves cover the same band with the same conditions
        Diff {
            name: "split",
            policies: policies(ty, variant, size, Edit::Split),
            v1_implies_v2: true,
            v2_implies_v1: true,
        },
        // a forbid only removes allowed requests, and it covers requests
        // tier 1 of (asset 0, role 0) allows
        Diff {
            name: "forbid",
            policies: policies(ty, variant, size, Edit::AddForbid),
            v1_implies_v2: false,
            v2_implies_v1: true,
        },
    ];
    Generated {
        name,
        schema: schema(ty, variant),
        policies: policies(ty, variant, size, Edit::None),
        diffs,
    }
}
