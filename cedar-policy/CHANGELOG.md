# Changelog

All notable changes to this project will be documented in this file.
Changes affecting only the CLI are documented [separately](../cedar-policy-cli/CHANGELOG.md).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The "Cedar Language Version" refers to the language version as documented in the [Cedar Policy Language Guide](https://docs.cedarpolicy.com/other/doc-history.html). The language version may differ from the Rust crate version because a breaking change for the Cedar Rust API may or may not be a breaking change for the Cedar language.

Starting with version 3.2.4, changes marked with a star (*) are _language breaking changes_, meaning that they have the potential to affect users of Cedar, beyond users of the `cedar-policy` Rust crate. Changes marked with a star change the behavior of a Cedar parser, the authorization engine, or policy validator.

## [Unreleased]

Cedar Language Version: TBD

### Changed

- The JSON schema returned by `ffi::link_schemas` writes record types shared more than once as a generated common
  type in the empty namespace. Two such outputs can't be combined with `Schema::from_schema_fragments`, which
  rejects the duplicate common types.

### Fixed

- Converting a PST policy or template (`Policy::from_pst`, `Template::from_pst`, `PolicySet::from_pst`) now returns
  an `InvalidAnnotation` error for an annotation key that is not in normalized form, such as `"ann0 "` or
  `"ann0 // c"`, instead of silently renaming it to `ann0`.
- The JSON schema format now accepts `{"type": "EntityOrCommon"}` with no `name` as a reference to a common
  type named `EntityOrCommon`. Converting a Cedar schema with `context: EntityOrCommon` to JSON can
  now be parsed back.
- Displaying a policy parsed from JSON no longer panics when the policy contains an `__extn` value escape that
  calls a method-style extension function with no arguments, such as
  `{"Value": {"__extn": {"fn": "isIpv4", "args": []}}}`.
- `Entities::is_ancestor_of` now returns `true` when both arguments are the same entity and that entity exists in the
  `Entities`, matching the semantics of `in` (#2805).

## [4.16.0] - 2026-12-16

Cedar Language Version: 4.7

Note: we are deprecating the `partial-eval`, `permissive-validate`, `partial-validate` and `entity-manifest` features
and will be removing them in future versions of Cedar.

### Added

- Implemented [RFC 71 (trailing commas)](https://github.com/cedar-policy/rfcs/blob/main/text/0071-trailing-commas.md)
  for bracketed lists in the Cedar schema syntax: entity type lists (`in [A, B,]`, `principal: [A, B,]`),
  action parent lists (`in ["a", "b",]`) and enum choices (`enum ["a", "b",]`). (#1605)

### Changed

- make validation reject unknown entities when partial-eval feature is disabled (#2771).
- Validating a large policy set with many errors is faster, as hashing a source location no longer hashes the
  whole policy text (#2598).
- The `datetime` extension no longer depends on the unmaintained `chrono` crate. The parts of `chrono` 0.4.45
  that Cedar uses are now vendored in `cedar-policy-core`. Datetime behavior is unchanged (#2714).
- `Schema::schema_link` now permits enumerated entity types in multiple partial schemas when their possible values
  agree, independent of declaration order (#2713).
- External entity types in partial schemas can now have enumerated entity types as direct or transitive ancestors.
  An external declaration still cannot be resolved by linking it to an enum definition (#2713).
- Parse errors suggest `&&` and `||` for mistaken logical operators `and`, `or`, `&`, and `|` (#944).
- `Debug` for `PolicySet` now prints each policy and template as Cedar text keyed by id, and the template of each
  template-linked policy, instead of the internal representation with its source locations (#1254).
- `Debug` for `Schema` and for errors from parsing entities and contexts against a schema prints types in the same
  syntax as `Display` instead of their internal representation (#2739).

### Fixed

- For the experimental `tpe` feature, fixed `TpeResponse::reauthorize` (and other uses of TPE residuals) giving the
  wrong decision when a policy or entity contains an IPv4-mapped IPv6 address such as `::ffff:ff00:1`. The residual
  policy used mixed notation (`::ffff:255.0.0.1`), which `ip()` rejects, so the policy errored and was skipped (#2743).
- The validator now rejects a template-linked policy whose slot is filled with an entity of an enumerated entity type
  but an eid that is not one of the declared choices, as it already does for the equivalent static policy. Such a link
  would have been reported as a warning, and results in a policy that never applies (#2715).
- Added calls to `stacker` to guard against stack overflows when computing the transitive closure of a deep entity hierarchy (#2718).
- Schema errors list undefined types in lexicographic order by their displayed names. The first name
  determines the help message and source location (#833).
- Validation, parsing entities and contexts against a schema, and `Display` and `Debug` of schema types no
  longer take time or space exponential in the size of a schema whose common types refer to each other, as in
  `type T1 = { a: T0, b: T0 }; type T2 = { a: T1, b: T1 }; ...`. Types print at most 1000 constructors (#2739).
- In the experimental protobufs feature, schema validation (`try_validate`, used when decoding
  protobuf schemas) now rejects a reference to the empty-namespace `Action` type from inside a
  namespace `NS` that also defines actions. Cedar schema text and JSON
  resolve such a reference to `NS::Action`, so the schema changed meaning when printed and parsed again (#2745).
  `Schema::schema_link` also refuses a link that would produce such a schema.
- `Policy::to_cedar()` and `PolicySet::to_cedar()` now return `None` for a template-linked policy whose template
  came from JSON or PST, as they already did for one parsed from Cedar text. Previously they returned
  `Template Instance of ...`, which is not Cedar syntax.

## [4.15.0] - 2026-11-16

Cedar Language Version: 4.7

### Added

- Stabilized [RFC 99 (variadic `isInRange`)](https://github.com/cedar-policy/rfcs/blob/main/text/0099-ip-is-in-range-list.md), removing
  the experimental `variadic-is-in-range` feature flag and enabling the functionality by default.

### Changed

- The Cedar schema parser is now faster (~2-6x on benchmarks in `cedar-spec/cedar-benchmarking`) as a result of
  avoiding re-parsing ids (#2659).
- The policy formatter now writes attributes that are valid identifiers without quotes, so `principal["name"]`
  becomes `principal.name` and `principal has "name"` becomes `principal has name` (#2118).
- In the protobuf experimental feature, a protobuf `Schema` message has a new field `type_defs`, and `Type`
  a new variant `type_ref` that represents a reference to a type definition: a shared record type is encoded
  once as a type_def and referred to. Nested shared records now have an encoding linear in the schema size
  instead of exponential. A type converted on its own, outside a `Schema` message, has no `type_defs` and is
  still encoded as its expansion.
  Previous encodings still decode, but readers older than this change can't decode a `type_ref`.

### Added

- `*_with_depth_limit` parsing functions for `PolicySet`, `Policy`, and `Template` (Cedar and JSON formats), and for
  `Expression` and `RestrictedExpression` (Cedar format), to avoid stack overflows on deeply nested input. See the crate
  documentation for choosing a limit. (#2383)

## [4.14.1] - 2026-11-02

Cedar Language Version: 4.6

### Fixed

- Fixed `Entities::upsert_entities` keeping a stale ancestor when the same entity is given more than
  once in one batch.
- The policy formatter no longer puts a line break between a method name and its argument list when it splits
  a long attribute access chain (#2119).
- `Policy::to_cedar()` and `PolicySet::to_cedar()` now return `None` for policies and templates (e.g., from
  JSON) that cannot be represented in Cedar syntax, such as a method-style extension function call with no
  receiver (`{"offset": []}`) or an extended `has` with a non-identifier attribute. Previously they returned
  Cedar text that failed to parse (#2116).

- Fixed `Entities::add_entities` and the `add_entities_from_json_*` functions comparing a new entity's parents
  with the transitive closure of the stored entity with the same id. An identical entity was rejected as a
  duplicate when the stored one had indirect ancestors, and an entity whose parents differed but matched that
  closure was accepted as identical and its parents dropped. Entities are now identical when they have the same
  id, attributes, tags and parents.

## [4.14.0] - 2026-10-17

Cedar Language Version: 4.6

### Added

- Cedar now supports the `external` keyword to declare undefined entity type and action.
- `Schema` can now hold a partial schema, one that still has `external` declarations.
- `Schema::is_complete` reports whether any external entity type or action remain.
- `Schema::external_entity_types`,
  `Schema::defined_entity_types`, `Schema::external_actions` and `Schema::defined_actions` list the
  declarations on each side of that split (#2615).
- `Schema::schema_link` links any number of schemas, resolving each `external` declaration against a
  definition of the same name, and may itself return a partial schema that holds external entity type or action. `Schema::schema_link_complete`
  additionally requires the result to be complete. Both report the new `LinkError` (#2615).
- The new `ValidationError::IncompleteSchema` reports that policy validation was given a partial
  schema (#2615).
- The FFI gains `link_schemas` and `schema_completeness`, with the usual `_json` and `_json_str`
  variants, exposed to JavaScript as `linkSchemas` and `schemaCompleteness` (#2615).
- The protobuf encoding of a schema now carries `external` declarations, so a partial schema can be
  encoded and decoded (#2621).
- For the experimental `tpe` feature, TPE now reduces `has`, `hasTag`, `in` and `==` applied to non-erroring but unknown expressions when the schema provides enough information to determine the concrete value of the operation.

### Changed

- All existing API behavior remain unchanged for inputs that do not involve the new `external` keyword.
- Several `Schema` methods now have a defined behavior for `external` declarations: `Schema::entity_types`
  and `Schema::actions` list them, `Schema::action_entities` excludes external actions, `Schema::principals_for_action` and
  `Schema::resources_for_action` return `Some` with an empty iterator for external actions
  and `Schema::ancestors` finds an external entity type and includes its declared parent types
  in the hierarchy (#2615).
- `Validator::validate` and `Validator::validate_with_level` refuse a partial schema, reporting
  `ValidationError::IncompleteSchema`. Only a complete schema can be used to validate policies (#2615).
- `Request::new` accepts a partial schema that holds `external` declarations, and refuses a request whose
  action is external.
- `Entities::from_json_value` and friends likewise accept a partial schema and
  refuse an entity whose own type is external, while an entity of a defined type may refer to an
  external type in its attributes, tags and ancestors (#2615).
- `Context::from_json_value` and friends report `ContextJsonError::MissingAction` for an external
  action, as they already did for an absent one, and the error message changed accordingly (#2615).
- `EntityUid::from_str()` is faster (~15-30x on the `EntityUid parsing` benchmark), as it no longer
  parses the string and renders the result back out to check that the input was normalized. The same
  optimization was applied to `from_normalized_str()` for `InternalName`, `UnreservedId` and `AnyId`.
- `Authorizer::is_authorized()` is faster (~1.8x on the `is_authorized` benchmark, ~3x on a
  1,000-policy set), as each policy's condition is now built once instead of on every evaluation.
- Remove support for policy templates in the deprecated `entity-manifest` feature. Policy templates
  were previously accepted, but slots were not included in the manifest.

### Fixed

- `Entities::from_json_value()`, `from_json_str()`, `from_json_file()`, and `from_entities()` now return the same
  error every time for the same input when more than one entity, attribute, tag, or ancestor is invalid. Previously
  the reported error depended on `HashMap` iteration order and could change between calls. Schema conformance errors
  are now reported for the entity with the smallest `EntityUid`, and within an entity for the lexicographically
  smallest attribute or tag name (#2504).

## [4.13.0] - 2026-09-15

Cedar Language Version: 4.5

### Changed

- *A `has` expression with a chain of attributes (`e has a.b.c`) now converts to JSON as a
  single `has` node whose `attr` field is an array (`["a", "b", "c"]`), instead of a
  conjunction of one-attribute `has` checks (`(e has a) && (e.a has b) && (e.a.b has c)`).
  A single-attribute `has` still converts with `attr` as a string. The evaluation result is
  unchanged (#2560).
- Invalid action application errors ("Unable to find an applicable action given the policy scope constraints")
  are now reported as validation warnings instead of errors. These do not indicate that a run-time
  error may exist in the policy. They are similar to the impossible policy warning, indicating that a policy
  cannot apply to any request. This change makes it possible to remove entries from an `appliesTo` list
  without introducing validation errors. Callers that want to keep rejecting these policies should check
  `ValidationResult::validation_warnings` for `ValidationWarning::InvalidActionApplication` (#2545).
- For the `tpe` experimental feature,  `is_authorized_batched` now automatically loads actions
  entities from the schema, and will now return immediately on reaching a concrete authorization decision (#2554).
- For the `tpe` experimental feature, removed the `BatchedEvalError::MissingEntities` error variant
  which was never constructed (#2554).
- For the `tpe` experimental feature, `PolicySet::tpe` is faster on large policy sets
  (~1.4x on a 25,000-policy set) (#2558).


### Fixed
- Fixed `Policy::try_into_pst()` and `Template::try_into_pst()` to preserve policy IDs for text- and JSON-backed values, restoring `PolicySet::try_into_pst()` / `PolicySet::from_pst()` round trips (#2543).
- In the experimental `protobufs` feature, the `Schema::decode` function now accepts schemas that reference `Action` entity types not defined in the schema. This was previously  rejected (#2491).
- For the experimental `tpe` feature, fixed `TpeResponse::policy_set` to return the residual policies, matching `TpeResponse::policies` as documented. Previously it returned the original policies (#2540).
- For the experimental `tpe` feature, partial entity validation now accept action entities with unknown components. The `UnknownActionComponent` is now never returned and is deleted (#2555).

## [4.12.0] - 2026-07-28

Cedar Language Version: 4.5

### Fixed

- Fixed `schema_to_json_with_resolved_types` to support converting schemas that use the `Action` entity type as an attribute type.
  Previously this was reported as an error; it now converts to a correct JSON schema. (#2400)
- Added missing validation check when decoding a protobuf policy set that template-linked policy IDs do not collide with template IDs. (#2441)
- `PolicySet::from_pst` now returns an error if a map key doesn't match the id of its corresponding template or policy, instead of silently accepting the malformed input (#2444).
- For the experimental `tpe` feature, fixed `PartialEntities::from_json_value` to return an error given two entities with duplicate ids.
- Fixed issue where the derived implementations of `Ord` and `PartialOrd` for `EntityUid`s did not order instances lexicographically by type, then by entity id (#2463, #2483).

### Added
- Public syntax tree (`pst`) support for `variadic-is-in-range` feature: a variadic `isInRange` is modelled by a `pst::Expr::VariadicOp{...}` in the PST (#2380).
- For the experimental `tpe` feature, added functions for inspecting partial evaluation results. Adds `TpeResponse::reason` to get the ids for policies
  contributing to the authorization decision, and specific iterators to list true/false/error/residual permit/forbid policy IDs. Also adds `TpeResponse::get_policy`
  to lookup a partially evaluated policy by id, and `TpeResponse::policy_set` to retrieve all partial evaluated policies as a `PolicySet`.

### Changed

- The experimental protobuf `encode` method now returns `Result<Vec<u8>, EncodeError>` instead of `Vec<u8>`. Encoding rejects expressions and schema types whose nesting depth would exceed prost's decode recursion limit, returning `EncodeError::MaxDepthExceeded`. This prevents a class of bugs where successfully encoded data could not be decoded.
- The experimental protobuf decoding API now validates its inputs, checking structural invariants on entities, expressions, templates, policy sets, and schemas. Additionally, `Entities::decode` now computes the transitive closure instead of assuming it is already computed. These changes may result in lower performance for protobuf decoding. The previous, unvalidated behavior is available via the new `decode_unchecked` methods (e.g., `Entities::decode_unchecked`) for trusted encoded data.
- For the experimental `tpe` feature, `TpeResponse::residual_policies` is updated to return only _non-trivial_ residuals and
  `TpeResponse::nontrivial_residual_policies` is deprecated. The previous behavior (iterating all residuals including trivial ones)
  is available via `TpeResponse::policies`.
- Validating policies with `Validator` against a `Schema` with a large action set now uses substantially less peak memory and avoids redundant per-request work, especially under concurrent load. (#2439)

## [4.11.2] - 2026-06-22

Cedar Language Version: 4.5

### Fixed

- Fixed transitive closure computation for schemas with cyclic entity type hierarchies of length ≥ 3 (introduced in 4.11.0).

## [4.11.1] - 2026-06-09

Cedar Language Version: 4.5

### Fixed

- Protobuf parsing for expression now error on encountering a `like` pattern element with multiple characters in a single `PatternElem::Char` instead of dropping the extra characters.
- Slot identifiers are now checked for JSON policy templates using slots in `is Type in ?slot` scope constraints. Loading a JSON format policy using `principal is Type in ?resource` or `resource is Type in ?principal`. (#2351)

## [4.11.0] - 2026-05-18

Cedar Language Version: 4.5

### Added

- Public syntax tree (`pst`) module for programmatic construction, inspection, and manipulation of Cedar policies. Accessible via `to_pst()` / `try_into_pst()` / `from_pst()` on `Policy`, `Template`, and `PolicySet`. `try_into_pst()` consumes the value to avoid cloning. TPE residual policies can be converted to PST for structured inspection of residual expressions. Third-party types used in PST fields (`SmolStr`, `LinkedHashMap`, `NonEmpty`) are re-exported from the `pst` module. (#816, #366)
- The Type-aware partial evaluation (TPE) experimental feature now supports template-linked policies. This would previously return a `SlotNotSupportedError` error.
  This error variant is removed and replaced with `UnlinkedSlotError`, occurring only when slot in a linked policy is not bound. (#2314).

### Fixed

- Improved Cedar schema parse help for two common syntax mistakes: forgetting `appliesTo` before an action block, and adding `;` after a namespace declaration. (#1043, #1044)
- `FunctionArgumentValidation` errors now include a help message describing the expected format for extension function arguments: `decimal`, `ip`, `datetime`, and `duration`. (#834)
- Serialization of residual policies with `error()` nodes does not fail, instead results in JSON with `{"error": []}`. (#2202)
- Fixed conversion from `protobuf` policy sets to public type for policy sets containing templates and template-linked policies. (#2330)
- Fixed deserialization from protobuf of entity and context attributes containing extension values. (#2344)

## [4.10.0] - 2026-04-23

Cedar Language Version: 4.5

### Added

- Extended `has` operator in JSON policies, maintaining backwards-compatible desugaring of extended `has` in Cedar policies to json (#1889).

### Changed

- Explicit failure when using experimental features `tolerant-ast` and `protobuf` together: serialization of policies with error in action constraint fails (#2248, #2247).

### Fixed

- Decoding entities with parents and indirect ancestors in `protobuf` (#2240).


## [4.9.1] - 2026-02-27

Cedar Language Version: 4.4

### Changed

- Minor optimizations to decimal parsing (#2156) and constructing constant identifiers (#1880).

## [4.9.0] - 2026-02-09

Cedar Language Version: 4.4

### Added

- `Entity::attrs()` and `Entity::tags()` to iterate over all attributes/tags of an `Entity` (#2084)
- `to_json_value()` methods on `Entities`, `Context`, and `EntityUid` (matching the existing one on `Entity`) (#2085)
- `From` or `TryFrom` impls for converting public types into their corresponding FFI versions in
the `ffi` module (new impls on `ffi::EntityUid`, `ffi::Context`, `ffi::Entities`, `ffi::Policy`,
`ffi::Template`, and `ffi::StaticPolicySet`) (#2085)
- `schema_to_json_with_resolved_types()` function, which takes in a Cedar schema and returns a json schema without any instances of EntityOrCommon; they're all either Entity or CommonType (#2058)
- More derives (`PartialEq`, `Clone`, etc) for a number of types in the `ffi` module (#2083)
- TPE: Simplify `<residual> && false` to `false` and `<residual> || true` to `true` when `<residual>` is error-free. (#2091)

### Fixed

- Policy formatting for record literals and index-style attribute access. (#2117, fixing #959 and #1005)

## [4.8.2] - 2025-12-09

Cedar Language Version: 4.4

### Changed

- Deprecated `entity-manifest` experimental feature. Consumers of these functions should migrate to the `tpe` feature and use `PolicySet::is_authorized_batch`. (#1945)

### Fixed

- Fixed authorization and other error messages to correctly display all diagnostic information. (#1944)

## [4.8.1] - 2025-11-25
Cedar Language Version: 4.4

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [4.8.0] - 2025-11-17

Cedar Language Version: 4.4

### Added

- Added `TpeResponse::residual_policies` and `TpeResponse::nontrivial_residual_policies` to get residual policies under experimental feature `tpe`. (#1906)
- Added `PartialEntity::new` and `PartialEntities::from_partial_entities` to programmatically construct `PartialEntity` and `PartialEntities` under feature `tpe`. (#1916)

### Changed

- For the `tpe` experimental feature, `PartialEntities::from_concrete` now requires a `Schema` and will validate the entities,
  ensuring that a `PartialEntities` object always meets the preconditions required for type aware partial evaluation. (#1903)
- Evaluate `has` operation when the LHS record is projectable during partial evaluation. (#1912)
- Deprecated schema parsing errors `ActionAttributesContainEmptySet`, `UnsupportedActionAttribute`, `ActionAttrEval`, and `ExprEscapeUsed`.
  These errors are never returned, so it is safe to delete any associated error handling code. (#1929)
- Made policy validation for `in`, `==`, and `hasTag` slightly more permissive to match the formally verified Lean model. (#1931)
- Increase partial evaluation precision for `if-then-else`, `or`, `and` expressions (#1940)

### Fixed

- Removed incorrect dependency of feature `partial-eval` of feature `tpe`. (#1898)
- Fixed incomplete policy ID renaming by `PolicySet::merge`. Updated policy IDs were correctly reflected when getting a
  policy with `PolicySet::policy` and `PolicySet::template`, but `Policy::id`, `Template::id`, and `Policy::template_id`
  continued to return the original id.
- Fixed issue where `SchemaFragment::to_cedarschema` could return a string that is not a valid Cedar schema.

## [4.7.1] - 2025-11-25
Cedar Language Version: 4.4

### Fixed

- Fixed parsing of small negative decimal literals. (#1966)

## [4.7.0] - 2025-10-13

Cedar Language Version: 4.4

### Added

- Added `Schema::actions_for_principal_and_resource` to list actions which apply to a particular principal and resource type.
- For the `tpe` experimental feature, added `PolicySet::query_actions` to list the actions which might be authorized given partial request with an unknown action.
- For the `tpe` experimental feature, added `PartialEntities::empty` to conveniently construct an empty partial entity set.

## [4.6.2] - 2025-11-26
Cedar Language Version: 4.4

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [4.6.1] - 2025-10-10

Cedar Language Version: 4.4

### Fixed

- Fixed doc.rs build (#1878)

## [4.6.0] - 2025-10-06

Cedar Language Version: 4.4

### Added

- Added `deep_eq` to the `Entity` and `Entities` structs to allow comparing these objects for structural equality. (#1723)
- Added `stateful_is_authorized`, `preparse_policy_set` and `preparse_schema` to support stateful evaluation using a cached policy set and schema, in the `ffi` module. (#1831, fixing #1829)
- Added `has_non_scope_constraint` for `Policy` and `Template`, returning `true` if the policy or template has a `when` or `unless` condition. (#1852)
- Implemented variadic `ipaddr.isInRange` that returns `true` if the target `ipaddr` is in range for any of the arguments as described in [RFC 99](https://github.com/cedar-policy/rfcs/blob/main/text/0099-ip-is-in-range-list.md), under the experimental flag `variadic-is-in-range`. (#1775)
- Implemented type-aware partial evaluation as described in [RFC 95](https://github.com/cedar-policy/rfcs/blob/main/text/0095-type-aware-partial-evaluation.md), under the
  experimental flag `tpe`. (#1575)
- Implemented batched evaluation, also under the experimental flag `tpe`. Batched evaluation allows for permission queries against large databases of entities. (#1812)

### Changed

- Bumped MSRV to 1.85 (#1683)

## [4.5.2] - 2025-11-26
Cedar Language Version: 4.4

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [4.5.1] - 2025-08-14

Cedar Language Version: 4.4

### Added

- Added the ability to serialize Unknown values to JSON. Matching the format that is currently
  allowed for deserializing Unknown Values. (#1748)

### Changed

- Allow multiple argument extension function calls in entity JSON format. (#1697)

### Fixed

- Fixed multiple functions on `Entities` to correctly consider entity tags when determining whether two entities are identical.
  These functions will now only consider two entities identical if they have the same identifiers, attributes, ancestors, and tags.
  Attempting to create an `Entities` object where a duplicated entity identifier maps to two entities with different tags will now
  result in an error. Attempting to validate an action entity with any tags will always result in an error. This change
  specifically impacts `from_entities`, `add_entities`, `add_entities_from_json_file`, `add_entities_from_json_value`,
  and `add_entities_from_json_str`. (#1725)
- Fixed bug with template linked policies where previously, slots appearing within the `is in` operator were not
  correctly filled. This fix may cause some templates that would previously validate (in error) to no longer validate. (#1728)

## [4.5.0] - 2025-06-30
Cedar Language Version: 4.4

### Added

- Added `Entities::upsert_entities()` to add or update `Entity`s in an `Entities` struct (resolving #1479)
- Added schema parsing functions to improve compatibility with JSON schema originally writing for versions 2.5.0
  and earlier. These functions will ignore unrecognized keys in some positions where they are currently an error,
  matching the behavior of earlier versions.  This is intended help some users migrate to the current 4.0 schema
  format. The new functions are deprecated and placed behind the `deprecated-schema-compat` feature. (#1600)
- `Expression::new_duration`, `Expression::new_datetime`, `RestrictedExpression::new_duration`,
   and `RestrictedExpression::new_datetime` (#1614)
- Added a function to be able to split a policy set parsed from a single string into its component static
  policies and templates. The relevant function is `policy_set_text_to_parts` in the `ffi` module (#1629).
- Implemented [RFC 71 (trailing commas)](https://github.com/cedar-policy/rfcs/blob/main/text/0071-trailing-commas.md)
  for Cedar policy files. (#1606)

### Changed

- Allow entity attributes and tags to contain Action-typed entities, and pass
  policy/entity/request validation (#1652)
- Changed experimental `entity-manifest` function `compute_entity_manifest` to
  accept an `&Validator` instead of `&Schema`. Callers can construct a `Validator`
  from a schema with `Validator::new` afterwhich a reference to the original
  schema can be retrieved using `Validator::schema`. (#1584)
- Bumped MSRV to 1.82 (#1611)

## [4.4.2] - 2025-11-26
Cedar Language Version: 4.3

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [4.4.1] - 2025-05-22

Cedar Language Version: 4.3

### Fixed

- Apply entity conformance checking to tags (#1604)

## [4.4.0] - 2025-04-23

Cedar Language Version: 4.3

### Added

- Stabilized [RFC 76](https://github.com/cedar-policy/rfcs/blob/main/text/0076-entity-slice-validation.md), removing
  the experimental `level-validate` feature flag. That functionality is now available
  without the feature flag. Stabilization comes with changes to fix bugs in the features.
  Level validation is now more permissive when checking `if` expressions (fixing #1507),
  and stricter when checking record literals and entity tag operations (fixing #1505 and #1503). (#1567)
- Implemented [RFC 53 (enumerated entity types)](https://github.com/cedar-policy/rfcs/blob/main/text/0053-enum-entities.md)  (#1377)
- Stabilized [RFC 80 (`datetime` extension)](https://github.com/cedar-policy/rfcs/blob/main/text/0080-datetime-extension.md), making `datetime` a default feature. (#1541)
- Added `Entities::remove_entities()` to remove `Entity`s from an `Entities` struct (#1453, resolving #701)
- Added `PolicySet::merge()` to merge a `PolicySet` into another `PolicySet` struct (#1476, resolving #610)
- Added `to_cedar` functions for `PolicySet`, `Policy`, and `Template` that
  render the policy in the Cedar syntax. These functions can be used to convert
  JSON formatted policies into the human-readable syntax (#1510, resolving #461)
- Added `Validator::schema()` to get a reference to the `Schema` even after it has been
  consumed to construct a `Validator` (#1524)
- Added `Schema::request_envs()` to get all of the `RequestEnv`s that are valid
  according to the schema. (This joins the existing `Policy::get_valid_request_envs()`
  and `Template::get_valid_request_envs()` that return the subset of request envs that
  are valid for a particular policy or template.) (#1547)
- Added `EntityId::unescaped()`, analogous to `EntityId::escaped()`. This is simply an
  alias for `EntityId::as_ref()` with the `AsRef` impl that produces `&str`. (#1555)
- Added `PartialResponse::unknown_entities` method (#1557)
- Added `Entities::len` and `Entities::is_empty` methods (#1562, resolving #1523)

### Changed

- Changed `Entities::add_entities` and `Entities::from_entities` to ignore structurally equal entities with the same Entity UID.
- For `protobufs` experimental feature, a number of changes to the interface and
  the Protobuf format definitions, as we continue to iterate towards making this
  feature stable. (#1488, #1495, #1506, #1535)
- Bump MSRV to 1.81 (#1542)
- `HierarchyNotRespected` validation error is no longer returned (although the
  error variant remains, to avoid a breaking change). This means that in some
  edge cases, policies that previously failed to validate under strict validation
  will now pass validation, probably with an `ImpossiblePolicy` warning. (#1355,
  resolving #638)

## [4.3.4] - 2025-11-26
Cedar Language Version: 4.2

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [4.3.3] - 2025-02-25

Cedar Language Version: 4.2

### Changed

- Significant changes to the API for the experimental `protobufs` feature
  (#1452, #1467, others)

### Fixed

- Fixed the experimental `protobufs` feature so that code depending on `cedar-policy`
  with this feature now successfully builds, even if that code is not part of the
  same Cargo workspace as `cedar-policy`, `cedar-policy-core`, etc (#1452).
- Fixed a bug in the experimental `entity-manifest` feature. If an entity appears as
  both a possible value for a scope variable and an entity literal, slicing
  using entity manifests will now correctly capture all necessary attributes (#1429).
- Fixed a bug in the experimental `entity-manifest` and `level-validate`
  features. These features failed to consider any attribute accesses occurring
  inside the guard of an `if` expression when guard expression had a singleton
  boolean type (#1462).

## [4.3.2] - 2025-02-12
Cedar Language Version: 4.2

### Fixed

- Assume sufficient stack space when it cannot be determined (#1446, resolving #1443).
  Note that on platforms not supported by `stacker` (e.g., Wasm, Android), this means
  that large inputs may result in stack overflows and crashing the process.
  On all platforms supported by `stacker` (Linux, macOS, ...), Cedar will
  continue to return the graceful error `RecursionLimit` instead of crashing.

## [4.3.1] - 2025-01-23
Cedar Language Version: 4.2

### Fixed

- Disable doc generation for feature `protobufs`, unblocking that for other features (#1434)

## [4.3.0] - 2025-01-21
Cedar Language Version: 4.2

### Added

- Implemented [RFC 62 (extended `has` operator)](https://github.com/cedar-policy/rfcs/blob/main/text/0062-extended-has.md)  (#1327, resolving #1329)
- Implemented [RFC 80 (`datetime` extension)](https://github.com/strongdm/cedar-rfcs/blob/datetime-rfc/text/0080-datetime-extension.md) as an experimental feature under flag `datetime` (#1276, #1415)
- Added new `.isEmpty()` operator on sets (#1358, resolving #1356)
- Implemented [RFC 48 (schema annotations)](https://github.com/cedar-policy/rfcs/blob/main/text/0048-schema-annotations.md) (#1316)
- Implemented [RFC 74 (entity manifests and slicing)](https://github.com/cedar-policy/rfcs/pull/74) behind the experimental `entity-manifest` flag (#1239)
- Added protobuf schemas and (de)serialization behind the experimental `protobufs` flag (#1277, #1345)
- New `Entity::new_with_tags()` and `Entity::tag()` functions (#1402, resolving #1374)
- Added `Request::context` and `Context::get` methods to allow easy extraction of  values from the context by key (#1318)
- For the `partial-eval` experimental feature, added `PartialResponse::reauthorize_with_bindings` to accept substitutions from an iterator and deprecated `PartialResponse::reauthorize` (#1387)
- For the `partial-eval` experimental feature, added `RequestBuild::unknown_principal_with_type` and `RequestBuild::unknown_resource_with_type` methods, allowing an unknown principal or resource to be constrained to a certain entity type (#1391)
- Added `Clone` implementations for more types (#1324)

### Changed

- Stopped emitting warnings for identifiers containing certain printable ASCII
  characters (e.g., `/` and `:`) (#1336, resolving #621)

### Fixed

- Attach source code to certain errors so that `miette::Report`s derived from these errors are self-contained (#1351, resolving #977 and #1335)

## [4.2.3] - 2025-11-26
Cedar Language version: 4.1

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)


## [4.2.2] - 2024-11-11
Cedar Language version: 4.1

### Changed

- The error associated with parsing a non-existent extension function additionally
  includes a suggestion based on available extension functions (#1280, resolving #332).
- The error associated with parsing a non-existent extension method additionally
  includes a suggestion based on available extension methods (#1289, resolving #246).
- Improved entity validation speed, particularly for large schemas with many
  actions (#1290 and #1296, resolving #1285)

### Fixed

- Some misleading parser errors for JSON schema with mistakes in nested attribute definitions (#1270, resolving #417)
- Cedar schema printer now correctly prints entity tags (#1304)

## [4.2.1] - 2024-10-08
Cedar Language version: 4.1

### Fixed

- Fixes a minor issues preventing documentation from building on docs.rs

## [4.2.0] - 2024-10-07
Cedar Language version: 4.1

### Added

- Added `sub_entity_literals` API (#1233).
- Added level validation [RFC 76](https://github.com/cedar-policy/rfcs/pull/76) as an experimental feature.
- Annotations without explicit values. It is now possible to write an annotation `@my_annotation` as
  short-hand for `@my_annotation("")` (#1231, resolving #1031).
- Stabilized [RFC 82](https://github.com/cedar-policy/rfcs/pull/82), removing
  the experimental `entity-tags` feature flag. That functionality is now available
  without the feature flag.

### Changed

- The validator provides a more specific hint when an action ID cannot be found
  and the same action ID with `Action::` has been defined (#1258, resolving #166)

## [4.1.1] - 2025-11-26
Cedar Language Version: 4.0

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [4.1.0] - 2024-09-30
Cedar Language Version: 4.0

### Added

- Added `get_entity_literals` API (#1149).
- Implemented [RFC 82](https://github.com/cedar-policy/rfcs/pull/82), adding
  entity tags to the Cedar language under experimental flag `entity-tags` (#1204, #1207, #1213, #1218)
- Added public APIs to get language and SDK version numbers (#1219).

### Fixed

- The formatter will now consistently add a trailing newline. (resolving #1217)

## [4.0.0] - 2024-09-16
Cedar Language Version: 4.0

### Added

- Additional functionality to the JSON FFI including parsing utilities (#1079)
  and conversion between the Cedar and JSON formats (#1087)
- (*) Schema JSON syntax now accepts a type `EntityOrCommon` representing a
  typename that can resolve to either an entity or common type, matching the
  behavior of typenames written in the human-readable (Cedar) syntax. (#1060, as
  part of resolving #579)

### Changed

- (*) Implemented [RFC 70](https://github.com/cedar-policy/rfcs/blob/main/text/0070-disallow-empty-namespace-shadowing.md).
  In both the Cedar and JSON schema syntaxes, it is now illegal to define the
  same entity name, common type name, or action name in both the empty namespace
  and a nonempty namespace.
- (*) Implemented [RFC 52](https://github.com/cedar-policy/rfcs/blob/main/text/0052-reserved-namespaces.md).
  Names containing `__cedar` (e.g., `__cedar`, `A::__cedar`, `__cedar::A`, and
  `A::__cedar::B`) are now invalid. (#969)
- The API around `Request::new` has changed to remove the `Option`s
  around the entity type arguments. See [RFC 55](https://github.com/cedar-policy/rfcs/blob/main/text/0055-remove-unspecified.md).
- Replaced uses of "natural", "human", "human-readable", and "custom" with "Cedar" (#1114).
  APIs with these names are changed accordingly. E.g., `Schema::from_str_natural` to `Schema::from_cedarschema_str`.
  Moreover, the `FromStr` implementations of `Schema` and `SchemaFragment`
  now parse strings in the Cedar schema format. Use `Schema::from_json_str` and `SchemaFragment::from_json_str`
  to parse strings in the JSON schema format.
- Significantly reworked all public-facing error types to address some issues
  and improve consistency. See issue #745.
- Finalized the `ffi` module and `cedar-wasm` crate which were preview-released
  in 3.2.0. This involved API breaking changes in both. See #757 and #854.
- (*) Changed policy validation to reject comparisons and conditionals between
  record types that differ in whether an attribute is required or optional. (#769)
- (*) Improved consistency between JSON and Cedar schema formats. Both now
  forbid using `Bool`, `Boolean`, `Entity`, `Extension`, `Long`, `Record`, `Set`,
  and `String` as common type names. (#1150, resolving #1139)
- Changed the FFI to error on typos or unexpected fields in the input JSON (#1041)
- Changed `Policy::parse` and `Template::parse` to accept an `Option<PolicyId>`
  instead of `Option<String>` to set the policy id (#1055, resolving #1049)
- `PolicySet::template_annotation` now returns `Option<&str>` as opposed to
  `Option<String>` in the previous version (#1131, resolving #1116)
- Moved `<PolicyId as FromStr>::Err` to `Infallible` (#588, resolving #551)
- Removed unnecessary lifetimes from some validation related structs (#715)
- Marked errors/warnings related to parsing and validation as `non_exhaustive`,
  allowing future variants to be added without a breaking change. (#1137, #1169)

### Removed

- (*) Removed unspecified entity type. See [RFC 55](https://github.com/cedar-policy/rfcs/blob/main/text/0055-remove-unspecified.md).
- Removed integration testing harness from the `cedar-policy` crate. It is now
  in an internal crate, allowing us to make semver incompatible changes. (#857)
- Removed the (deprecated) `frontend` module in favor of the new `ffi` module
  introduced in 3.2.0. See #757.
- Removed `ParseErrors::errors_as_strings`.  Callers should consider examining
  the rich data provided by `miette::Diagnostic`, for instance `.help()` and
  `labels()`. Callers can continue using the same behavior by calling
  `.iter().map(ToString::to_string)`. (#882, resolving #543)
- Removed `ParseError::primary_source_span`. Callers should use the location
  information provided by `miette::Diagnostic` via `.labels()` and
  `.source_code()` instead. (#908)
- Removed `Display` impl for `EntityId` in favor of explicit `.escaped()` and
  `.as_ref()` for escaped and unescaped representations (respectively) of the
  `EntityId`; see note there (#921, resolving #884)

### Fixed

- (*) JSON format Cedar schemas will now fail to parse if they reference an unknown
  extension type. This was already an error for human-readable schema syntax. (#890, resolving #875)
- (*) Schemas can now reference entity and common types defined in the empty namespace,
  even in contexts occurring in a non-empty namespace. (#1060, resolving #579)

## [3.4.3] - 2026-06-22
Cedar Language Version: 3.4

### Fixed

- Slot identifiers are now checked for JSON policy templates using slots in `is Type in ?slot` scope constraints. Loading a JSON format policy using `principal is Type in ?resource` or `resource is Type in ?principal`. (#2351)

## [3.4.2] - 2025-11-26
Cedar Language Version: 3.4

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [3.4.1] - 2024-09-23
Cedar Language Version: 3.4

### Fixed

- The schema format conversion method `SchemaFragment::to_cedarschema` will now
  return a name collision error when trying to convert a schema where any
  namespaced type name collides with an unqualified type. This avoids a
  situation where format conversion could change the target of an entity type
  reference. (#1212, resolving #1063) This _does not_ change what schema are
  accepted by the parsing functions for either format.

## [3.4.0] - 2024-09-16
Cedar Language Version: 3.4

### Added

- Convenience methods `num_of_policies()` and `num_of_templates()` to see how
  many policies and templates a policy set has (#1180)
- `Entity` is now `Hash`. The hash implementation compares the hash of
  the entity UID (#1186)

### Fixed

- (*) `Entities::from_entities()` will now correctly reject record
  attributes with superfluous attributes. (#1177, resolving #1176)

## [3.3.1] - 2025-11-26
Cedar Language Version: 3.4

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [3.3.0] - 2024-08-19
Cedar Language Version: 3.4

### Added

- JSON representation for Policy Sets, along with methods like
  `::from_json_value/file/str` and `::to_json` for `PolicySet`. (#783,
  resolving #549)
- Methods for reading and writing individual `Entity`s as JSON (#924,
  resolving #807)
- `Context::into_iter` to get the contents of a `Context` and `Context::merge`
  to combine `Context`s, returning an error on duplicate keys (#1027,
  resolving #1013)
- Several new APIs for schemas to allow accessing principal and resource
  types, action entity uids, etc. (#1141, resolving #1134)

### Changed

- Added deprecation warnings to APIs that will be removed in the upcoming 4.0
  release, as well as wrapper methods with the new names, where appropriate.
  See the notes under that release for more details. (#1128)
- Reduced precision of partial evaluation for `||`, `&&`,  and conditional
  expressions. `if { foo : <unknown> }.foo then 1 + "hi" else false` now
  evaluates to `if <unknown> then 1 + "hi" else false`. (#874)
- Removed the `error` extension function, which was previously used during
  partial evaluation. (#874)

### Fixed

- (*) JSON format Cedar policies will now fail to parse if the action scope
  constraint contains a non-action entity type, matching the behavior for
  human-readable Cedar policies. (#943, resolving #925)
- `Template` parsing functions (e.g., `Template::parse()`) will now fail when
  passed a static policy as input. Use the `Policy` parsing functions instead.
  (#1108, resolving #1095)

## [3.2.5] - 2025-11-26
Cedar Language Version: 3.3

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [3.2.4] - 2024-08-07
Cedar Language Version: 3.3

_Note:_ 3.2.2 and 3.2.3 skipped to maintain consistency with the `cedar-wasm` package

### Fixed

- (*) JSON format Cedar policies will now fail to parse if any annotations are not
  valid Cedar identifiers. (#1004, resolving #994)
- (*) `unknown()` is no longer a valid extension function if `partial-eval`
  is not enabled as a feature. (#1101, resolving #1096)

## [3.2.1] - 2024-05-31
Cedar Language Version: 3.3

### Fixed

- Fixed policy formatter dropping newlines in string literals. (#870, #910, resolving #862)
- Fixed a performance issue when constructing an error for accessing
  a non-existent attribute on sufficiently large records (#887, resolving #754)
- Fixed identifier parsing in human-readable schemas (#914, resolving #913)
- Fixed the typescript generated type for `ffi::AuthorizationCall` to remove
  unsupported string option (#939)
- Fixed Wasm build script to be multi-target in JS ecosystem (#933)

## [3.2.0] - 2024-05-17
Cedar Language Version: 3.3

### Added

- `Expression::new_ip`, `Expression::new_decimal`, `RestrictedExpression::new_ip`,
   and `RestrictedExpression::new_decimal` (#661, resolving #659)
- `Entities::into_iter` (#713, resolving #680)
- `Entity::into_inner` (#685, resolving #636)
- New `ffi` module with an improved FFI interface. This will replace the
  `frontend` module in the 4.0 release, but is available now for early adopters;
  the `frontend` module is now deprecated.
  This should be considered a preview-release of `ffi`; more API breaking
  changes are anticipated for Cedar 4.0. (#852)
- `wasm` Cargo feature for targeting Wasm (and the `cedar-wasm` crate was added
  to this repo).
  This should be considered a preview-release of `cedar-wasm`; more API
  breaking changes are anticipated for Cedar 4.0. (#858)

### Changed

- Common type definitions in both human-readable and JSON schemas may now
  reference other common type definitions. There may not be any cycles formed by
  these references. (#766, resolving #154)
- Improved validation error messages when incompatible types appear in
  `if`, `==`, `contains`, `containsAll`, and `containsAny` expressions. (#809, resolving #346)
- Deprecated error `TypeErrorKind::ImpossiblePolicy` in favor of warning
  `ValidationWarningKind::ImpossiblePolicy` so future improvements to Cedar
  typing precision will not result in breaking changes. (#716, resolving #539)
- Rework API for the `partial-eval` experimental feature (#714, #817, #838).
- Validation errors for unknown entity types and action entities now
  report the precise source location where the unknown type was encountered.
  Error for invalid use of an action now includes a source location containing
  the offending policy. (#802, #808, resolving #522)
- Deprecated the `frontend` module in favor of the new `ffi` module. The
  `frontend` module will be removed from `cedar-policy` in the next major version.
  See notes above about `ffi`. (#852)
- Deprecated the integration testing harness code. It will be removed from the
  `cedar-policy` crate in the next major version. (#707)

### Fixed

- Validation error message for an invalid attribute access now reports the
  correct attribute and entity type when accessing an optional attribute that is
  itself an entity. (#811)
- The error message returned when parsing an invalid action scope constraint
  `action == ?action` no longer suggests that `action == [...]` would be a
  valid scope constraint. (#818, resolving #563)
- Fixed policy formatter reordering some comments around if-then-else and
  entity identifier expressions. (#861, resolving #787)

## [3.1.5] - 2025-11-26
Cedar Language Version: 3.2

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [3.1.4] - 2024-05-17
Cedar Language Version: 3.2

### Fixed

- The formatter will now fail with an error if it changes a policy's semantics. (#865)

## [3.1.3] - 2024-04-15
Cedar Language Version: 3.2

### Changed

- Improve parser errors on unexpected tokens. (#698, partially resolving #176)
- Validation error messages render types in the new, more readable, schema
  syntax. (#708, resolving #242)
- Improved error messages when `null` occurs in entity json data. (#751,
  resolving #530)
- Improved source location reporting for error `found template slot in a when clause`.
  (#758, resolving #736)
- Improved `Display` implementation for Cedar schemas, both JSON and human
  syntax. (#780)

### Fixed

- Support identifiers in context declarations in the human-readable schema
  format. (#734, resolving #681)

## [3.1.2] - 2024-03-29
Cedar Language Version: 3.2

### Changed

- Implement [RFC 57](https://github.com/cedar-policy/rfcs/pull/57): policies can
  now include multiplication of arbitrary expressions, not just multiplication of
  an expression and a constant.

## [3.1.1] - 2024-03-14
Cedar Language Version: 3.1

### Fixed

- `ValidationResult` methods `validation_errors` and `validation_warnings`, along with
  `confusable_string_checker`, now return iterators with static lifetimes instead of
  custom lifetimes, fixing build for latest nightly Rust. (#712)
- Validation for the `in` operator to no longer reports an error when comparing actions
  in different namespaces. (#704, resolving #642)

## [3.1.0] - 2024-03-08
Cedar Language Version: 3.1

### Added

- Implementation of the human-readable schema format proposed in
  [RFC 24](https://github.com/cedar-policy/rfcs/blob/main/text/0024-schema-syntax.md).
  New public APIs `SchemaFragment::from_*_natural`,
  `SchemaFragment::as_natural`, and `Schema::from_*_natural` (#557)
- `PolicyId::new()` (#587, resolving #551)
- `EntityId::new()` (#583, resolving #553)
- `AsRef<str>` implementation for `PolicyId` (#504, resolving #503)
- `Policy::template_links()` to retrieve the linked values for a
  template-linked policy (#515, resolving #489)
- `AuthorizationError::id()` to get the id of the policy associated with an
  authorization error (#589)
- For the `partial-eval` experimental feature: added
  `Authorizer::evaluate_policies_partial()` (#593, resolving #474)
- For the `partial-eval` experimental feature: added
  `json_is_authorized_partial()` (#571, resolving #570)

### Changed

- Better integration with `miette` for various error types. If you have
  previously been just using the `Display` trait to get the error message from a
  Cedar error type, you may want to consider also examining other data provided
  by the `miette::Diagnostic` trait, for instance `.help()`.
  Alternately, you can use `miette` and its `fancy` feature to format the error
  and all associated information in a pretty human-readable format or as JSON.
  For more details, see `miette`'s
  [documentation](https://docs.rs/miette/latest/miette/index.html). (#477)
- Cedar reserved words like `if`, `has`, and `true` are now allowed as policy
  annotation keys. (#634, resolving #623)
- Add hints suggesting how to fix some type errors. (#513)
- The `ValidationResult` returned from `Validator::validate` now has a static
  lifetime, allowing it to be used in more contexts. The lifetime parameter
  will be removed in a future major version. (#512)
- Improve parse error around invalid `is` expressions. (#491, resolving #409)
- Improve parse error message when a policy includes an invalid template slot.
  The error now identifies that the policy used an invalid slot and suggests using
  one of the valid slots. (#487, resolving #451)
- Improve parse error messages to more reliably notice that a function or
  method does exist when it is called with an incorrect number of arguments or
  using the wrong call style. (#482)
- Include source spans on more parse error messages. (#471, resolving #465)
- Include source spans on more evaluation error messages. (#582)
- Changed error message on `SchemaError::UndeclaredCommonTypes` to report
  fully qualified type names. (#652, resolving #580)
- For the `partial-eval` experimental feature: make the return values of
  `RequestBuilder`'s `principal`, `action`, `resource`, `context` and
  `schema` functions `#[must_use]`. (#502)
- For the `partial-eval` experimental feature: make `RequestBuilder::schema`
  return a `RequestBuilder<&Schema>` so the `RequestBuilder<&Schema>::build`
  method checks the request against the schema provided and the
  `RequestBuilder<UnsetSchema>::build` method becomes infallible. (#591,
  resolving #559)
- For the `permissive-validate` experimental feature: `X in []` is typed `False`
  for all `X`, including unspecified `X`. (#615)

### Fixed

- Action entities in the store will pass schema-based validation without requiring
  the transitive closure to be pre-computed. (#581, resolving #285)
- Variables qualified by a namespace with a single element are correctly
  rejected. E.g., `foo::principal` is an error and is not parsed as
  `principal`. Variables qualified by a namespace of any size comprised entirely
  of Cedar keywords are correctly rejected. E.g., `if::then::else::principal` is
  an error. (#594 and #597)
- The entity type tested for by an `is` expression may be an identifier shared
  with a builtin variable. E.g., `... is principal` and `... is action` are now
  accepted by the Cedar parser. (#595, resolving #558)
- Policies containing the literal `i64::MIN` can now be properly converted to
  the JSON policy format. (#601, resolving #596)
- `Policy::to_json` does not error on policies containing special identifiers
  such as `principal`, `then`, and `true`. (#628, resolving #604)
- `Template::from_json` errors when there are slots in template conditions.
  (#626, resolving #606)

## [3.0.2] - 2025-11-26
Cedar Language Version: 3.0

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [3.0.1] - 2023-12-21
Cedar Language Version: 3.0

### Fixed

- Possible panic (when stack size limit reached) in `Context::empty()` (#524,
  fixed by #526)

## [3.0.0] - 2023-12-15
Cedar Language Version: 3.0

### Added

- The `is` operation as described in
  [RFC 5](https://github.com/cedar-policy/rfcs/blob/main/text/0005-is-operator.md).
  (#396)
- Marked the `Template::from_json` and `Template::to_json` apis as public (#458)
- New APIs to `Entities` to make it easy to add a collection of entities to an
  existing `Entities` structure. (#276)
- `PolicySet::remove_static`, `PolicySet::remove_template` and
  `PolicySet::unlink` to remove policies from the policy set. (#337, resolving #328)
- `PolicySet::get_linked_policies` to get the policies linked to a `Template`. (#337)
- Export the `cedar_policy_core::evaluator::{EvaluationError, EvaluationErrorKind}` and
  `cedar_policy_core::authorizer::AuthorizationError` error types. (#260, #271)
- `ParseError::primary_source_span` to get the primary source span locating an
  error. (#324)
- `ValidationResult::validation_warnings` to access non-fatal warnings returned
  by the validator and `ValidationResult::validation_passed_without_warnings`.
  The main validation entry point now checks for warnings previously only
  available through `confusable_string_checker`. (#404)
- `Entity::new_no_attrs()` which provides an infallible constructor for `Entity`
  in the case that there are no attributes. (See changes to `Entity::new()`
  below.) (#430)
- `RestrictedExpression::new_entity_uid()` (#442, resolving #350)
- Experimental API `PolicySet::unknown_entities` to collect unknown entity UIDs
  from a `PartialResponse`. (#353, resolving #321)

### Changed

- Implement [RFC 19](https://github.com/cedar-policy/rfcs/blob/main/text/0019-stricter-validation.md),
  making validation slightly more strict, but more explainable. (#282)
- Implement [RFC 20](https://github.com/cedar-policy/rfcs/blob/main/text/0020-unique-record-keys.md),
  disallowing duplicate keys in record values (including record literals in
  policies, request `context`, and records in entity attributes). (#375)
- `Request::new()` now takes an optional schema argument, and validates the request
  against that schema. To signal validation errors, it now returns a `Result`.
  (#393, resolving #191)
- `Entities::from_*()` methods now automatically add action entities present in
  the `schema` to the constructed `Entities`, if a `schema` is provided. (#360)
- `Entities::from_*()` methods now validate the entities against the `schema`,
  if a `schema` is provided. (#360)
- `Entities::from_entities()` and `Entities::add_entities()` now take an
  optional schema argument. (#360)
- `Diagnostics::errors()` now returns an iterator over `AuthorizationError`s.
  (#260)
- `Response::new()` now expects a `Vec<AuthorizationError>` as its third
  argument. (#260)
- Change the semantics of equality for IP ranges. For example,
  `ip("192.168.0.1/24") == ip("192.168.0.3/24")` was previously `true` and is now
  `false`. The behavior of equality on single IP addresses is unchanged, and so is
  the behavior of `.isInRange()`. (#348)
- Standardize on duplicates being errors instead of last-write-wins in the
  JSON-based APIs in the `frontend` module. This also means some error types
  have changed. (#365, #448)
- `Entity::new()` now eagerly evaluates entity attributes, leading to
  performance improvements (particularly when entity data is reused across
  multiple `is_authorized` calls). As a result, it returns `Result`, because
  attribute evaluation can fail. (#430)
- `Entities::from_json_*()` also now eagerly evaluates entity attributes, and as
  a result returns errors when attribute evaluation fails. (#430)
- `Entity::attr()` now returns errors in many fewer cases (because the attribute
  is stored in already-evaluated form), and its error type has changed. (#430)
- `Context::from_*()` methods also now eagerly evaluate the `Context`, and as
  a result return errors when evaluation fails. (#430)
- Rename `cedar_policy_core::est::EstToAstError` to
  `cedar_policy_core::est::FromJsonError`. (#197)
- Rename `cedar_policy_core::entities::JsonDeserializationError::ExtensionsError`
  to `cedar_policy_core::entities::JsonDeserializationError::ExtensionFunctionLookup`.
  (#360)
- Rename variants in `SchemaError`. (#231)
- `SchemaError` has a new variant corresponding to errors evaluating action
  attributes. (#430)
- Improve schema parsing error messages when a cycle exists in the action
  hierarchy to includes an action which is part of the cycle (#436, resolving
  #416).
- `<EntityId as FromStr>::Error` is now `Infallible` instead of `ParseErrors`.
  (#372)
- Improve the `Display` impls for `Policy` and `PolicySet`, and add a `Display`
  impl for `Template`.  The displayed representations now more closely match the
  original input, whether the input was in string or JSON form. (#167, resolving
  #125)
- `ValidationWarning::location` and `ValidationWarning::to_kind_and_location`
  now return `&SourceLocation<'a>` instead of `&'a PolicyID`, matching
  `ValidationError::location`. (#405)
- `ValidationWarningKind` is now `non_exhaustive`, allowing future warnings to
  be added without a breaking change. (#404)

### Fixed

- Evaluation order of operand to `>` and `>=`. They now evaluate left to right,
  matching all other operators. This affects what error is reported when there is
  an evaluation error in both operands, but does not otherwise change the result
  of evaluation. (#402, resolving #112)
- Updated `PolicySet::link` to not mutate internal state when failing to link a static
  policy. With this fix it is possible to create a link with a policy id
  after previously failing to create that link with the same id from a static
  policy. (#412)
- Fixed schema-based parsing of entity data that includes unknowns (for the
  `partial-eval` experimental feature). (#419, resolving #418)

### Removed

- Removed `__expr` escape from Cedar JSON formats, which has been deprecated
  since Cedar 1.2. (#333)
- Move `ValidationMode::Permissive` behind an experimental feature flag.
  To continue using this feature you must enable the `permissive-validate`
  feature flag. (#428)

## [2.5.1] - 2025-11-25
Cedar Language Version: 2.2

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [2.5.0] - 2024-09-16
Cedar Language Version: 2.2

### Added

- Convenience methods `num_of_policies()` and `num_of_templates()` to see how
  many policies and templates a policy set has (#1180)

## [2.4.8] - 2025-11-26
Cedar Language Version: 2.2

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [2.4.7] - 2024-05-31
Cedar Language Version: 2.2

### Fixed

- Fixed policy formatter reordering some comments around if-then-else and
  entity identifier expressions. (#861, resolving #787)
- Fixed policy formatter dropping newlines in string literals. (#870, #910, resolving #862)

## [2.4.6] - 2024-05-17
Cedar Language Version: 2.2

### Fixed

- The formatter will now fail with an error if it changes a policy's semantics. (#865)

## [2.4.5] - 2024-04-01
Cedar Language Version: 2.2

### Changed

- Implement [RFC 57](https://github.com/cedar-policy/rfcs/pull/57): policies can
  now include multiplication of arbitrary expressions, not just multiplication of
  an expression and a constant.

## [2.4.4] - 2024-03-08
Cedar Language Version: 2.1

### Changed

- Calling `add_template` with a `PolicyId` that is an existing link will now error. (#671, backport of #456)

### Fixed

- Updated `PolicySet::link` to not mutate internal state when failing to link a static
  policy. With this fix it is possible to create a link with a policy id
  after previously failing to create that link with the same id from a static
  policy. (#669, backport of #412)
- Action entities in the store will pass schema-based validation without requiring
  the transitive closure to be pre-computed. (#688, backport of #581)
- Policies containing the literal `i64::MIN` can now be properly converted to the JSON policy format. (#672, backport of #601)
- `Template::from_json` errors when there are slots in template conditions. (#672, backport of #626)
- `Policy::to_json` does not error on policies containing special identifiers such as `principal`, `then`, and `true`. (#672, backport of #628)

## [2.4.3] - 2023-12-21
Cedar Language Version: 2.1

### Fixed

- Reverted accidental breaking change to schema format introduced in the 2.3.2
  release.
  Attribute types in schema files may now contain unexpected keys (as they could
  before 2.3.2).
  As a side effect, schema parsing error messages are less useful when an
  attribute type is missing a required key.
  The 2.4.2 behavior, including the more useful error messages, remain available
  in all 3.x versions of Cedar.
  (#520)

## [2.4.2] - 2023-10-23
Cedar Language Version: 2.1

### Fixed

- Issue #370 related to how the validator handles template-linked policies.
  The validator will now produce the same result for an equivalent static
  and template-linked policy. (#371, resolving #370)

## [2.4.1] - 2023-10-12
Cedar Language Version: 2.1

### Added

- Experimental API to construct queries with `Unknown` fields for partial evaluation.

### Changed

- Improve validation error messages for access to undeclared attributes and
  unsafe access to optional attributes to report the target of the access. (#295)
- `EntityUid`'s impl of `FromStr` is no longer marked as deprecated. (#319)

### Fixed

- Issue #299 related to how partial evaluation handled conditions of `if`,
  resulting in a panic on some inputs.
- `Request::principal()`, `Request::action()`, and `Request::resource()` will
  now return `None` if the entities are unspecified (i.e., constructed by passing
  `None` to `Request::new()`). (#339)

## [2.4.0] - 2023-09-21
Cedar Language Version: 2.1

### Added

- New methods for `EntityTypeName`.
  - `basename` to get the basename (without namespaces).
  - `namespace_components` to get the namespace as an iterator over its components.
  - `namespace` to get the namespace as a single string.

### Changed

- Some error types now carry more information about the error, with error
  messages updated appropriately. For instance, the `RecordAttrDoesNotExist` error
  message now contains a list of attributes that _do_ exist.
- Improve error messages for some schema parsing errors.
  - When an entity type shape or action context is declared with type other than
  `Record`, the error message will indicated the affected entity type or action.
- Various other improvements to error messages and documentation for errors raised during
  policy parsing, validation, and evaluation.
- Increase precision for validating records.  Previously,
  `permit(principal, action, resource) when {{"foo": 5} has bar};` would validate.
  Now it will not, since we know `{"foo": 5} has bar` is `False`, and the
  validator will return an error for a policy that can never fire.

### Removed

- Uses of deprecated `__expr` escapes from integration tests.

## [2.3.4] - 2025-11-26
Cedar Language Version: 2.1

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## [2.3.3] - 2023-08-29
Cedar Language Version: 2.1

### Added

- Re-export `cedar_policy_core::entities::EntitiesError`.

### Changed

- Improve error messages and documentation for some errors raised during
  policy parsing, validation, and evaluation.
- More precise "expected tokens" lists in some parse errors.

### Fixed

- Issue #150 related to implicit namespaces for actions in `memberOf` lists in
  schemas. An action without an explicit namespace in a `memberOf` now
  correctly uses the default namespace. (#151)

## [2.3.2] - 2023-08-04
Cedar Language Version: 2.1

### Changed

- Improve error messages for some validation errors
- Improve error messages for some schema parsing errors.
  - Parsing a schema type without the `"type"` field will generate an error
    stating that `"type"` is a required field instead of an inscrutable error
    complaining about the untagged enum `SchemaType`.
  - Parsing a schema type with a `"type"` field corresponding to one of the
    builtin types but missing a required field for that type will generate an
    error stating that a required field is missing instead of claiming that it
    could not find "common types" definition for that builtin type.

### Fixed

- Issues #73 and #74 related to schema-based parsing.
  - Detect entities with parents of an incorrect entity type.
  - Detect entities with an undeclared entity type.

### Removed

- Move public API for partial evaluation behind experimental feature flag. To
  continue using this feature you must enable the `partial-eval` feature flag.

## [2.3.1] - 2023-07-20
Cedar Language Version: 2.1

### Fixed

- Panic in `PolicySet::link()` that could occur when the function was called
  with a policy id corresponding to a static policy. (#203)

## [2.3.0] - 2023-06-29
Cedar Language Version: 2.1

### Changed

- Implement
[RFC 9](https://github.com/cedar-policy/rfcs/blob/main/text/0009-disallow-whitespace-in-entityuid.md)
which disallows embedded whitespace, comments, and control characters in the
inputs to several Rust API functions including `EntityTypeName::from_str()` and
`EntityNamespace::from_str()`, as well as in some fields of the Cedar JSON
schema format (e.g., namespace declarations, entity type names), Cedar JSON
entities format (e.g., entity type names, extension function names) and the
Cedar JSON policy format used by `Policy::from_json()` (e.g., entity type names,
extension function names). The risk that this may be a breaking change for some
Cedar users was accepted due to the potential security ramifications; see
discussion in the RFC.

## [2.2.1] - 2025-11-26
Cedar Language Version: 2.0

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## 2.2.0 - 2023-05-25
Cedar Language Version: 2.0

### Added

- `Entities::write_to_json` function to api.rs.

## [2.1.1] - 2025-11-26
Cedar Language Version: 2.0

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## 2.1.0 - 2023-05-23
Cedar Language Version: 2.0

### Added

- `Schema::action_entities` to provide access to action entities defined in a schema.

### Changed

- Update `cedar-policy-core` dependency.

### Fixed

- Resolve warning in `Cargo.toml` due to having both `license` and `license-file` metadata entries.

## [2.0.4] - 2025-11-26
Cedar Language Version: 2.0

### Fixed

- Fixed parsing of small negative decimal literals. (#1964)

## 2.0.3 - 2023-05-17
Cedar Language Version: 2.0

### Fixed

- Update `Cargo.toml` metadata to correctly represent this crate as Apache-2.0 licensed.

## 2.0.2 - 2023-05-10
Cedar Language Version: 2.0

## 2.0.1 - 2023-05-10
Cedar Language Version: 2.0

## 2.0.0 - 2023-05-10
Cedar Language Version: 2.0
- Initial release of `cedar-policy`.

[Unreleased]: https://github.com/cedar-policy/cedar/compare/v4.11.2...main
[4.11.2]: https://github.com/cedar-policy/cedar/compare/v4.11.1...v4.11.2
[4.11.1]: https://github.com/cedar-policy/cedar/compare/v4.11.0...v4.11.1
[4.11.0]: https://github.com/cedar-policy/cedar/compare/v4.10.0...v4.11.0
[4.10.0]: https://github.com/cedar-policy/cedar/compare/v4.9.1...v4.10.0
[4.9.1]: https://github.com/cedar-policy/cedar/compare/v4.9.0...v4.9.1
[4.9.0]: https://github.com/cedar-policy/cedar/compare/v4.8.2...v4.9.0
[4.8.2]: https://github.com/cedar-policy/cedar/compare/v4.8.1...v4.8.2
[4.8.1]: https://github.com/cedar-policy/cedar/compare/v4.8.0...v4.8.1
[4.8.0]: https://github.com/cedar-policy/cedar/compare/v4.7.0...v4.8.0
[4.7.0]: https://github.com/cedar-policy/cedar/compare/v4.6.0...v4.7.0
[4.6.0]: https://github.com/cedar-policy/cedar/compare/v4.5.1...v4.6.0
[4.5.1]: https://github.com/cedar-policy/cedar/compare/v4.5.0...v4.5.1
[4.5.0]: https://github.com/cedar-policy/cedar/compare/v4.4.1...v4.5.0
[4.4.1]: https://github.com/cedar-policy/cedar/compare/v4.4.0...v4.4.1
[4.4.0]: https://github.com/cedar-policy/cedar/compare/v4.3.3...v4.4.0
[4.3.3]: https://github.com/cedar-policy/cedar/compare/v4.3.2...v4.3.3
[4.3.2]: https://github.com/cedar-policy/cedar/compare/v4.3.1...v4.3.2
[4.3.1]: https://github.com/cedar-policy/cedar/compare/v4.3.0...v4.3.1
[4.3.0]: https://github.com/cedar-policy/cedar/compare/v4.2.2...v4.3.0
[4.2.2]: https://github.com/cedar-policy/cedar/compare/v4.2.1...v4.2.2
[4.2.1]: https://github.com/cedar-policy/cedar/compare/v4.2.0...v4.2.1
[4.2.0]: https://github.com/cedar-policy/cedar/compare/v4.1.0...v4.2.0
[4.1.0]: https://github.com/cedar-policy/cedar/compare/v4.0.0...v4.1.0
[4.0.0]: https://github.com/cedar-policy/cedar/compare/v3.4.0...v4.0.0
[3.4.3]: https://github.com/cedar-policy/cedar/compare/v3.4.2...v3.4.3
[3.4.2]: https://github.com/cedar-policy/cedar/compare/v3.4.1...v3.4.2
[3.4.1]: https://github.com/cedar-policy/cedar/compare/v3.4.0...v3.4.1
[3.4.0]: https://github.com/cedar-policy/cedar/compare/v3.3.0...v3.4.0
[3.3.0]: https://github.com/cedar-policy/cedar/compare/v3.2.4...v3.3.0
[3.2.4]: https://github.com/cedar-policy/cedar/compare/v3.2.1...v3.2.4
[3.2.1]: https://github.com/cedar-policy/cedar/compare/v3.2.0...v3.2.1
[3.2.0]: https://github.com/cedar-policy/cedar/compare/v3.1.4...v3.2.0
[3.1.4]: https://github.com/cedar-policy/cedar/compare/v3.1.3...v3.1.4
[3.1.3]: https://github.com/cedar-policy/cedar/compare/v3.1.2...v3.1.3
[3.1.2]: https://github.com/cedar-policy/cedar/compare/v3.1.1...v3.1.2
[3.1.1]: https://github.com/cedar-policy/cedar/compare/v3.1.0...v3.1.1
[3.1.0]: https://github.com/cedar-policy/cedar/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/cedar-policy/cedar/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/cedar-policy/cedar/compare/v2.5.0...v3.0.0
[2.5.0]: https://github.com/cedar-policy/cedar/compare/v2.4.7...v2.5.0
[2.4.7]: https://github.com/cedar-policy/cedar/compare/v2.4.6...v2.4.7
[2.4.6]: https://github.com/cedar-policy/cedar/compare/v2.4.5...v2.4.6
[2.4.5]: https://github.com/cedar-policy/cedar/compare/v2.4.4...v2.4.5
[2.4.4]: https://github.com/cedar-policy/cedar/compare/v2.4.3...v2.4.4
[2.4.3]: https://github.com/cedar-policy/cedar/compare/v2.4.2...v2.4.3
[2.4.2]: https://github.com/cedar-policy/cedar/compare/v2.4.1...v2.4.2
[2.4.1]: https://github.com/cedar-policy/cedar/compare/v2.4.0...v2.4.1
[2.4.0]: https://github.com/cedar-policy/cedar/compare/v2.3.3...v2.4.0
[2.3.3]: https://github.com/cedar-policy/cedar/compare/v2.3.2...v2.3.3
[2.3.2]: https://github.com/cedar-policy/cedar/compare/v2.3.1...v2.3.2
[2.3.1]: https://github.com/cedar-policy/cedar/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/cedar-policy/cedar/releases/tag/v2.3.0
