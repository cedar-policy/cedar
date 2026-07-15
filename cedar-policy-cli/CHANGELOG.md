# Changelog

All notable changes to Cedar CLI tool will be documented in this file.
Changes to the Cedar language, which are likely to affect users of the CLI, are documented separately in the [primary changelog](../cedar-policy/CHANGELOG.md).

## Unreleased

### Added

- For the experimental `cedar-entity-syntax` feature, added `--entities-format cedar` option to load
  entity data in the human-readable Cedar syntax instead of JSON (#2478).

### Fixed

- `format` no longer moves a comment on its own line to the end of the line before it when that line ends with a string
  literal. Formatting such a policy again changed it once more, so `format --check` failed right after `format --write`.

## 4.16.0

### Fixed

- `run-tests` now loads entity files referenced by test cases when `--tests` is a bare file name such as `tests.json`, instead of failing with "failed to canonicalize test file directory" (#2697).
- A policy or template without an `@id` annotation no longer makes the policy set fail to load with "duplicate template or policy id" when its generated id (`policy0`, `policy1`, ...) is also used in an `@id` annotation. It gets a fresh generated id instead (#2732).
- `translate-policy --direction json-to-cedar` now reports an error for a policy set with template links, instead of printing `Template Instance of ...` for each link.

## 4.15.0

### Fixed

- `evaluate` now adds the action entities from `--schema` to the store when `--entities` is not given, so `action in Action::"group"` follows the action hierarchy declared in the schema (#2680).

## 4.14.1

### Added

- `run-tests` command now supports loading entities from external JSON files. Test cases can reference entity files using a file path string instead of inline JSON, improving test readability for large entity sets and enabling entity reuse across multiple test cases.

### Fixed

- `translate-policy --direction json-to-cedar` now reports an error for JSON policies that cannot be represented in Cedar syntax, instead of printing a policy that fails to parse (#2116).

## 4.13.0

## 4.12.0

### Added

- `cedar license` subcommand printing the project license and bundled third-party attributions.
- Pre-built `cedar` binaries on GitHub releases for Linux (x86_64, aarch64), macOS (x86_64, aarch64), and Windows (x86_64), built via cargo-dist on `cedar-policy-cli-v*` tags.
- Experimental archive `cedar-policy-cli-experimental-<target>` with `tpe` and `analyze` (`cedar symcc`) enabled. The `symcc` subcommands additionally require [cvc5](https://github.com/cvc5/cvc5) installed at runtime.

### Changed

- The `authorize` command with the `--template-linked` argument will now error if the link file does not exist.
- For the experimental `tpe` and `partial-eval` features, an unknown authorization decision now causes the CLI to exit with exit code 4 instead of 0, making it distinguishable from a successful authorization allow decision (exit code 0).

### Fixed

- `symcc` single-policy and two-policy commands now error if the `--policies` file contains templates. Previously templates were silently ignored.
   Policy-set commands continue to accept and ignore templates with a warning.
- `run-tests` command now uses provided schema when parsing the context for tests cases.

## 4.11.2

## 4.11.1

## 4.11.0

### Changed

- Commands with a `--template-linked` argument will now error when failing to read a link file due to misconfigured file permissions or other similar errors.

## 4.10.0

### Added

- `symcc` subcommand exposing functionality in `cedar-policy-symcc`, for
analyzing Cedar policies and policysets using SMT solvers
- `--expression` option to `check-parse` command to check if a Cedar expression parses

## 4.9.1

## 4.9.0

### Added

- Added a new option when converting cedar schemas to JSON that allows the caller to get back a JSON schema where all types are resolved to commontype or entity (never entityOrCommon).
- Added an option to provide a schema to the `run-tests`
command so that the request, entities and policies are
checked against the schema, tests fail should schema validation fail.

## 4.8.2

## 4.8.1

## 4.8.0

### Added

- Add `tpe` command to run type-aware partial evaluation under feature flag `tpe` (#1894)

## 4.7.1

## 4.7.0

## 4.6.2

## 4.6.1

## 4.6.0

### Added

- New `run-tests` command to run policy tests in JSON format (#1641)

## 4.5.2

## 4.5.1

## 4.5.0

## 4.4.2

## 4.4.1

## 4.4.0

### Added

- Added `json-to-cedar` direction to `translate-policy` command. (#1510, resolving #461)
- Added `--level` option to the `validate` command, exposing level validation
  through the CLI. (#1508, resolving #1501)
- Improved the `check-parse` command, which now checks the parse of policies, schema,
  and/or entities (whatever is passed). (#1548)

## 4.3.4

## 4.3.3

## 4.3.2

## 4.3.1

## 4.3.0

### Added

- Add schema options `schema` and `schema-format` for the `partially-authorize`
  command (#1416, resolving #1332)

## 4.2.3

## 4.2.2

## 4.2.1

## 4.2.0

## 4.1.1

## 4.1.0

### Fixed

- The formatter will now consistently add a trailing newline, and checking if a
  file is formatted with `--check` will require a trailing newline. (resolving #1217)

### Added

- Add a command `language-version` to print the Cedar language version (#1219)


## 4.0.1

## 4.0.0

### Changed

- The default `--schema-format` is now `cedar` for all subcommands that take
  `--schema-format`. (#750)
- The `--partial-validate` option has been replaced with `--validation-mode`,
  taking the values `strict`, `permissive` (new) and `partial`.
  The latter two are kept behind their respective feature flags. (#915)
- CLI arguments `--policy-format` and `--schema-format` now take options
  `cedar` or `json`, as opposed to `human` or `json`. Similarly, `--direction`
  takes `cedar-to-json` or `json-to-cedar`. (#1114)

## 3.4.3

## 3.4.2

## 3.4.1

- The `translate-schema` command will now fail when trying to convert a schema to the
  Cedar schema format where any namespaced type name collides with an
  unqualified type. (#1212, resolving #1063) This _does not_ change what schema
  in either format are accepted by the other commands.

## 3.4.0

## 3.3.1

## 3.3.0

### Added

- `translate-policy` command that translates a policy set in its Cedar format
  to the JSON format (except comments). (#987)
- `visualize` command that allows entity JSON files to be visualized using the
  graphviz format. (#960)
- All commands that read policies in JSON format now accept a policy set in
  addition to a single policy or a policy template. (#1057)
- experimental `partially-authorize` command (#1082)

## 3.2.5

## 3.2.4

## 3.2.1

## 3.2.0

### Added

- A `--write` flag for the `format` subcommand. This flag writes the formatted
  policy to the file specified by the `--policies` flag. (#795)
- A `--check` flag for the `format` subcommand. This flag checks if the policy
  is already formatted and exits with a non-zero status if it is not. (#798, resolving #796)

## 3.1.4

## 3.1.3

- The `translate-schema` command now produces prettier output.

## 3.1.2

## 3.1.1

## 3.1.0

Now uses Cedar language version 3.1.0.

### Added

- Added support for the human-readable schema format (`--schema-format human`
  when a schema is needed). The default schema format is still JSON for backward
  compatibility.
- Added command `translate-schema` that translates a schema in the JSON format
  to its human-readable format and vice versa (except comments).
- The `-p`/`--policies` flag can now be omitted across all subcommands where it
  is present. If the flag is omitted, policies will be read from `stdin`.
- `--policy-format` flag to many subcommands, allowing you to pass policies in
  JSON format. The default remains `human` format.
- The `validate` command now takes a `--template-linked` / `-k` optional argument,
  allowing you to validate template-linked policies.
- The `check-parse` command also now takes a `--template-linked` / `-k` optional
  argument, allowing you to check whether a template-linked-policies file parses.
- The `--template-linked` / `-k` argument is now also optional to `link`
  (previously required). If not provided, the linked policy will only be shown on
  stdout; if it is provided, the indicated file will be updated with the new link
  (as before).
- The `evaluate` command now shows source spans on parse errors.

### Fixed

- The `link` command now accepts templates in the Cedar JSON (EST) syntax.

## 3.0.2

## 3.0.1

## 3.0.0

Now uses Cedar language version 3.0.0.

### Added

- `--deny-warnings` option to `validate` command. This option turns non-fatal
  warnings into errors.
- Requests are now validated by default if a schema is provided. This can be
  disabled with `--request-validation=false`.
- The `-s` short form can now be used for `--schema` across all subcommands.

### Changed

- The `-p` flag now always refers to `--policies` (not `--principal`) across all
  subcommands, while `-l` refers to `--principal`. Relatedly, the `--policies`
  long form of the flag is also now accepted across all subcommands.
- The short form of `--template-linked` was changed from `-t` to `-k`.
- The `format` subcommand no longer takes a positional file argument.

## 2.5.1

## 2.5.0

## 2.4.8

## 2.4.7

## 2.4.6

## 2.4.5

## 2.4.4

## 2.4.3

Now uses Cedar language version 2.1.3.

## 2.4.2

Now uses Cedar language version 2.1.2.

## 2.4.1

## 2.4.0

Now uses Cedar language version 2.1.1.

### Changed

- Input policies for `check-parse` command can be read from standard input.

### Fixed

- Duplicate policy ids in `@id` annotations cause the CLI to exit gracefully
  instead of panicking.

## 2.3.4

## 2.3.3

## 2.3.2

## 2.3.1

## 2.3.0

Now uses Cedar language version 2.1.0.

## 2.2.1

## 2.2.0

### Changed

- Update `cedar-policy` and `cedar-policy-core` dependencies.

## 2.1.1

## 2.1.0

### Changed

- Update `cedar-policy` and `cedar-policy-formater` dependencies.

### Fixed

- Resolve warning in `Cargo.toml` due to having both `license` and `license-file` metadata entries.

## 2.0.4

## 2.0.3

### Fixed

- Update `Cargo.toml` metadata to correctly represent this crate as Apache-2.0 licensed.

## 2.0.2

## 2.0.1

## 2.0.0

Initial release of `cedar-policy-cli`.

Uses Cedar language version 2.0.0.
