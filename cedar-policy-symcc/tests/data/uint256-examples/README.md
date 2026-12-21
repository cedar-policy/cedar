# uint256 example policies

Policy sets for the experimental `uint256` extension (RFC 117), used by
`tests/uint256_examples.rs` and by external benchmarking.

- `basic_transfer`: hand-written transfer policies with amounts in base units
  as `uint256`, with nested optional records read behind chains of `has`
  guards (up to four deep), hex and decimal literals, and the 2^256-1
  unlimited-allowance sentinel.
- `basic_transfer_long`: the same schema and policies with `Long` amounts in a
  coarser unit. It is structurally identical but not value-equivalent, so it
  is a timing baseline, not a semantic oracle.
- `complex_transfer`: a generated set of about 500 lines (assets x roles x
  tiers, per-user limits, forbid overrides, token-id sets, `has` chains 4 to 6
  deep), and `complex_transfer_long`, its paired `Long` version (same
  constants, `>= 0` guards). Both are produced by
  `tests/uint256_complex_transfer/mod.rs`; the test
  `complex_transfer_files_match_generator` fails if they drift from it, and
  `UINT256_COMPLEX_TRANSFER_UPDATE=1` regenerates them. Do not edit them by
  hand.

`tests/uint256_examples.rs` also generates two families of policy sets, in a
`uint256` and a `Long` version, whose verdicts are known by construction:
literal threshold bands (`L`) and a chain of comparisons between optional
nested attributes (`C`). It runs the `complex_transfer` queries at 100 lines;
the 250, 500 and 1000-line sizes are covered by an out-of-tree benchmark.

These files are not part of the `cedar-examples` mirror in `../cedar-examples`.
