# Symbolic Cedar Compiler (SymCC)

With this library, you can
- Compile [Cedar](https://www.cedarpolicy.com/) policies to logical constraints in [SMT-LIB](https://smt-lib.org/).
- Formally verify a number of useful properties about your Cedar policies with concrete counterexamples.

Our symbolic compiler and verifiers have been [formally modeled and verified in Lean](https://github.com/cedar-policy/cedar-spec/tree/main/cedar-lean#verified-properties)
to guarantee trustworthy verification results.

SymCC currently supports formally verifying the following properties:
- Policy never errors (`CedarSymCompiler::check_never_errors_opt`).
- Policy set always allows (`CedarSymCompiler::check_always_allows_opt`).
- Policy set always denies (`CedarSymCompiler::check_always_denies_opt`).
- Policy set subsumption (`CedarSymCompiler::check_implies_opt`).
- Policy set equivalence (`CedarSymCompiler::check_equivalent_opt`).
- Policy set disjointness (`CedarSymCompiler::check_disjoint_opt`).

For each of them, we also have the `CedarSymCompiler::check_*_with_counterexample_opt` counterparts that
produce a counterexample (a synthesized request and entity store) if the property is not true.

These functions take a `CompiledPolicy` or `CompiledPolicySet`, which you compile once per request
environment and can reuse across many queries.

## Setup

To get started, first download or compile the [cvc5-1.3.1](https://github.com/cvc5/cvc5/releases/tag/cvc5-1.3.1) SMT solver.
The following example assumes that you have set the following environment variable:
```sh
CVC5=<path to cvc5 1.3.1 executable>
```

### Solver versions

For `cedar-policy-symcc` 0.9.0, we recommend cvc5 1.3.1. The standard
Cedar test suite runs against that version in CI.

The solver benchmark also exercises cvc5 1.2.1 and 1.4.2 on the Cedar
example policies. cvc5 1.2.1 is the oldest version in this comparison.
The benchmark reports median end-to-end times across three serial runs
per version on the same CI runner.

## Example

To verify that a policy set does not always allow every well-formed request:
```rust
use tokio;
use std::str::FromStr;
use cedar_policy::{Schema, PolicySet, Authorizer, Decision};
use cedar_policy_symcc::{solver::LocalSolver, CedarSymCompiler, CompiledPolicySet, CompiledSchema};

#[tokio::main]
async fn main() {
    // Parse Cedar schema
    let schema = Schema::from_cedarschema_str(r#"
        entity User;
        entity Document { owner: User };
        action view appliesTo {
            principal: [User],
            resource: [Document]
        };
    "#).unwrap().0;

    // Parse Cedar policy set
    let policy_set = PolicySet::from_str(r#"
        permit(principal, action == Action::"view", resource)
        when { resource.owner == principal };
    "#).unwrap();

    // Initialize the symbolic compiler
    let cvc5 = LocalSolver::cvc5().unwrap();
    let mut compiler = CedarSymCompiler::new(cvc5).unwrap();

    // Encode the schema symbolically once, and reuse it for every request environment
    let compiled_schema = CompiledSchema::new(&schema).unwrap();

    // Iterate through all request environments and check the property
    for req_env in schema.request_envs() {
        // Validate, type check and symbolically compile the policy set
        // for this request environment
        let compiled_policies = CompiledPolicySet::compile(&policy_set, &req_env, &compiled_schema).unwrap();

        // Verify that `policy_set` does not always allow every request
        let always_allows = compiler.check_always_allows_opt(&compiled_policies).await.unwrap();
        assert!(!always_allows);

        // Similar to above, but returns a counterexample (a synthesized request
        // and entity store) which is denied by the policy set.
        let cex = compiler.check_always_allows_with_counterexample_opt(&compiled_policies).await.unwrap().unwrap();
        let resp = Authorizer::new().is_authorized(&cex.request, &policy_set, &cex.entities);
        assert!(resp.decision() == Decision::Deny);
    }
}
```

To learn more about what you can do with SymCC, see the documentation of the `CedarSymCompiler` type.

## Development

To build and test this crate, run the following commands from the root of the repository:
```sh
cargo build -p cedar-policy-symcc
CVC5=<absolute path to cvc5 1.3.1 executable> cargo test -p cedar-policy-symcc
```

Structure of this crate:
- `symcc` is the core library. It maps directly to the [Lean model](https://github.com/cedar-policy/cedar-spec/tree/main/cedar-lean/Cedar/SymCC).
- `lib.rs` is the frontend for `symcc`, and does not directly correspond to the Lean,
  but it provides an interface in terms of `cedar-policy` types rather than
  `cedar-policy-core` types.
