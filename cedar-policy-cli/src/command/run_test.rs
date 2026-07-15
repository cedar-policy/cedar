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

use clap::Args;
use miette::{IntoDiagnostic, Report, Result, WrapErr};
use owo_colors::OwoColorize;
use serde::de::{DeserializeSeed, IntoDeserializer};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;
use std::io::{BufReader, Write};
use std::path::Path;

use cedar_policy::*;

use crate::{
    load_entities, CedarExitCode, EntitiesFormat, OptionalSchemaArgs, PoliciesArgs, RequestJSON,
};

#[derive(Args, Debug)]
pub struct RunTestsArgs {
    /// Policies args (incorporated by reference)
    #[command(flatten)]
    pub policies: PoliciesArgs,
    /// Tests in JSON format
    #[arg(long, value_name = "FILE")]
    pub tests: String,
    #[command(flatten)]
    pub schema: OptionalSchemaArgs,
}

#[derive(Clone, Debug)]
enum TestResult {
    Pass,
    Fail(String),
}

/// Compare the test's expected decision against the actual decision
fn compare_test_decisions(test: &TestCase, ans: &Response) -> TestResult {
    if ans.decision() == test.decision.into() {
        let mut errors = Vec::new();
        let reason = ans.diagnostics().reason().collect::<BTreeSet<_>>();

        // Check that the declared reason is a subset of the actual reason
        let missing_reason = test
            .reason
            .iter()
            .filter(|r| !reason.contains(&PolicyId::new(r)))
            .collect::<Vec<_>>();

        if !missing_reason.is_empty() {
            errors.push(format!(
                "missing reason(s): {}",
                missing_reason
                    .into_iter()
                    .map(|r| format!("`{r}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        // Check that evaluation errors are expected
        let num_errors = ans.diagnostics().errors().count();
        if num_errors != test.num_errors {
            errors.push(format!(
                "expected {} error(s), but got {} runtime error(s){}",
                test.num_errors,
                num_errors,
                if num_errors == 0 {
                    "".to_string()
                } else {
                    format!(
                        ": {}",
                        ans.diagnostics()
                            .errors()
                            .map(|e| e.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
            ));
        }

        if errors.is_empty() {
            TestResult::Pass
        } else {
            TestResult::Fail(errors.join("; "))
        }
    } else {
        TestResult::Fail(format!(
            "expected {:?}, got {:?}",
            test.decision,
            ans.decision()
        ))
    }
}

/// Parse the test, validate against schema,
/// and then check the authorization decision
fn run_one_test(
    policies: &PolicySet,
    test: &serde_json::Value,
    validator: Option<&Validator>,
    test_file_dir: &Path,
) -> Result<TestResult> {
    let test = CheckedTestCaseSeed {
        schema: validator.map(Validator::schema),
        test_file_dir,
    }
    .deserialize(test.into_deserializer())
    .into_diagnostic()?;
    if let Some(validator) = validator {
        let val_res = validator.validate(policies, cedar_policy::ValidationMode::Strict);
        if !val_res.validation_passed_without_warnings() {
            return Err(Report::new(val_res).wrap_err("policy set validation failed"));
        }
    }
    let ans = Authorizer::new().is_authorized(&test.request, policies, &test.entities);
    Ok(compare_test_decisions(&test, &ans))
}

fn run_tests_inner(args: &RunTestsArgs) -> Result<CedarExitCode> {
    let policies = args.policies.get_policy_set()?;
    let tests = load_partial_tests(&args.tests)?;
    let validator = args.schema.get_schema()?.map(Validator::new);

    let test_file_dir = Path::new(&args.tests)
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut total_fails: usize = 0;

    println!("running {} test(s)", tests.len());
    for test in tests.iter() {
        if let Some(name) = test["name"].as_str() {
            print!("  test {name} ... ");
        } else {
            print!("  test (unnamed) ... ");
        }
        std::io::stdout().flush().into_diagnostic()?;
        match run_one_test(&policies, test, validator.as_ref(), test_file_dir) {
            Ok(TestResult::Pass) => {
                println!(
                    "{}",
                    "ok".if_supports_color(owo_colors::Stream::Stdout, |s| s.green())
                );
            }
            Ok(TestResult::Fail(reason)) => {
                total_fails += 1;
                println!(
                    "{}: {}",
                    "fail".if_supports_color(owo_colors::Stream::Stdout, |s| s.red()),
                    reason
                );
            }
            Err(e) => {
                total_fails += 1;
                println!(
                    "{}:\n  {:?}",
                    "error".if_supports_color(owo_colors::Stream::Stdout, |s| s.red()),
                    e
                );
            }
        }
    }

    println!(
        "results: {} {}, {} {}",
        tests.len() - total_fails,
        if total_fails == 0 {
            "passed"
                .if_supports_color(owo_colors::Stream::Stdout, |s| s.green())
                .to_string()
        } else {
            "passed".to_string()
        },
        total_fails,
        if total_fails != 0 {
            "failed"
                .if_supports_color(owo_colors::Stream::Stdout, |s| s.red())
                .to_string()
        } else {
            "failed".to_string()
        },
    );

    Ok(if total_fails != 0 {
        CedarExitCode::Failure
    } else {
        CedarExitCode::Success
    })
}

pub fn run_tests(args: &RunTestsArgs) -> CedarExitCode {
    run_tests_inner(args).unwrap_or_else(|e| {
        println!("{e:?}");
        CedarExitCode::Failure
    })
}

#[derive(Copy, Clone, Debug, Deserialize)]
enum ExpectedDecision {
    #[serde(rename = "allow")]
    Allow,
    #[serde(rename = "deny")]
    Deny,
}

impl From<ExpectedDecision> for Decision {
    fn from(value: ExpectedDecision) -> Self {
        match value {
            ExpectedDecision::Allow => Decision::Allow,
            ExpectedDecision::Deny => Decision::Deny,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct UncheckedTestCase {
    request: RequestJSON,
    entities: serde_json::Value,
    decision: ExpectedDecision,
    reason: Vec<String>,
    num_errors: usize,
}

#[derive(Clone, Debug)]
struct TestCase {
    request: Request,
    entities: Entities,
    decision: ExpectedDecision,
    reason: Vec<String>,
    num_errors: usize,
}

struct CheckedTestCaseSeed<'a> {
    schema: Option<&'a Schema>,
    test_file_dir: &'a Path,
}

impl<'de, 'a> DeserializeSeed<'de> for CheckedTestCaseSeed<'a> {
    type Value = TestCase;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        let UncheckedTestCase {
            request,
            entities,
            decision,
            reason,
            num_errors,
        } = UncheckedTestCase::deserialize(deserializer)?;

        let principal = request
            .principal
            .ok_or_else(|| serde::de::Error::missing_field("principal"))?;
        let principal = principal.parse().map_err(|e| {
            serde::de::Error::custom(format!("failed to parse principal `{principal}`: {e}",))
        })?;

        let action = request
            .action
            .ok_or_else(|| serde::de::Error::missing_field("action"))?;
        let action = action.parse().map_err(|e| {
            serde::de::Error::custom(format!("failed to parse action `{action}`: {e}",))
        })?;

        let resource = request
            .resource
            .ok_or_else(|| serde::de::Error::missing_field("resource"))?;
        let resource = resource.parse().map_err(|e| {
            serde::de::Error::custom(format!("failed to parse resource `{resource}`: {e}",))
        })?;

        let context =
            Context::from_json_value(request.context.clone(), self.schema.zip(Some(&action)))
                .map_err(|e| {
                    serde::de::Error::custom(format!(
                        "failed to parse context `{}`: {}",
                        request.context, e
                    ))
                })?;

        let request = Request::new(principal, action, resource, context, self.schema)
            .map_err(|e| serde::de::Error::custom(format!("failed to create request: {e}")))?;

        let entities = if let Some(entities_file) = entities.as_str() {
            let entities_path = self.test_file_dir.join(entities_file);

            let canonical_path = entities_path.canonicalize().map_err(|e| {
                serde::de::Error::custom(format!(
                    "failed to canonicalize path `{}`: {e}",
                    entities_path.display()
                ))
            })?;

            let canonical_dir = self.test_file_dir.canonicalize().map_err(|e| {
                serde::de::Error::custom(format!(
                    "failed to canonicalize test file directory `{}`: {e}",
                    self.test_file_dir.display()
                ))
            })?;

            if !canonical_path.starts_with(&canonical_dir) {
                return Err(serde::de::Error::custom(format!(
                    "entities file `{}` is outside of the test file directory `{}`",
                    canonical_path.display(),
                    canonical_dir.display()
                )));
            }

            load_entities(canonical_path, EntitiesFormat::Json, self.schema).map_err(|e| {
                serde::de::Error::custom(format!(
                    "failed to load entities from file `{}`: {e}",
                    entities_file
                ))
            })?
        } else {
            Entities::from_json_value(entities, self.schema)
                .map_err(|e| serde::de::Error::custom(format!("failed to parse entities: {e}")))?
        };

        Ok(TestCase {
            request,
            entities,
            decision,
            reason,
            num_errors,
        })
    }
}

/// Load partially parsed tests from a JSON file
/// (as JSON values first without parsing to TestCase)
fn load_partial_tests(tests_filename: impl AsRef<Path>) -> Result<Vec<serde_json::Value>> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .open(tests_filename.as_ref())
        .into_diagnostic()
        .wrap_err_with(|| {
            format!(
                "failed to open test file {}",
                tests_filename.as_ref().display()
            )
        })?;
    let reader = BufReader::new(f);
    serde_json::from_reader(reader)
        .into_diagnostic()
        .wrap_err_with(|| {
            format!(
                "failed to parse tests from file {}",
                tests_filename.as_ref().display()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_utils::render_err;

    fn schema() -> Schema {
        Schema::from_cedarschema_str(
            "entity User; entity Photo; action view appliesTo { principal: [User], resource: [Photo] };",
        )
        .expect("test schema should parse")
        .0
    }

    fn deserialize(
        schema: Option<&Schema>,
        request: serde_json::Value,
    ) -> Result<TestCase, String> {
        let test = serde_json::json!({
            "request": request,
            "entities": [],
            "decision": "deny",
            "reason": [],
            "num_errors": 0,
        });
        CheckedTestCaseSeed {
            schema,
            test_file_dir: &std::path::Path::new("."),
        }
        .deserialize(test.into_deserializer())
        .into_diagnostic()
        .map_err(|e| render_err(&e))
    }

    #[test]
    fn bad_principal() {
        let request = serde_json::json!({
            "principal": "not an euid",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });
        insta::assert_snapshot!(
            deserialize(None, request).unwrap_err(),
            @"  × failed to parse principal `not an euid`: unexpected token `an`"
        );
    }

    #[test]
    fn bad_action() {
        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "not an euid",
            "resource": "Photo::\"pic\"",
            "context": {},
        });
        insta::assert_snapshot!(
            deserialize(None, request).unwrap_err(),
            @"  × failed to parse action `not an euid`: unexpected token `an`"
        );
    }

    #[test]
    fn bad_resource() {
        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"view\"",
            "resource": "not an euid",
            "context": {},
        });
        insta::assert_snapshot!(
            deserialize(None, request).unwrap_err(),
            @"  × failed to parse resource `not an euid`: unexpected token `an`"
        );
    }

    #[test]
    fn action_not_in_schema() {
        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"delete\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });

        insta::assert_snapshot!(
            deserialize(Some(&schema()), request).unwrap_err(),
            @r#"  × failed to parse context `{}`: action `Action::"delete"` is not defined in the supplied schema"#
        );
    }

    #[test]
    fn principal_invalid_for_action() {
        let request = serde_json::json!({
            "principal": "Photo::\"pic\"",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });

        insta::assert_snapshot!(
            deserialize(Some(&schema()), request).unwrap_err(),
            @r#"  × failed to create request: principal type `Photo` is not valid for `Action::"view"`"#
        );
    }

    #[test]
    fn bad_context() {
        // `view` takes no context, so this context is invalid under the schema.
        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": { "unexpected": true },
        });

        // With a schema present the bad context is rejected.
        insta::assert_snapshot!(
            deserialize(Some(&schema()), request).unwrap_err(),
            @"  × failed to parse context `{\"unexpected\":true}`: while parsing context, record attribute `unexpected` should not exist according to the schema"
        );
    }

    #[test]
    fn entities_from_file_not_found() {
        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });
        let test = serde_json::json!({
            "request": request,
            "entities": "nonexistent.json",
            "decision": "deny",
            "reason": [],
            "num_errors": 0,
        });
        let result = CheckedTestCaseSeed {
            schema: None,
            test_file_dir: &std::path::Path::new("."),
        }
        .deserialize(test.into_deserializer());

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("nonexistent.json"));
    }

    #[test]
    fn entities_path_traversal_attack() {
        use std::fs;
        use std::fs::File;
        use std::io::Write;

        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });

        let temp_dir = tempfile::tempdir().expect("failed to create temp dir");

        // Create a nested test directory to simulate real test file organization
        let test_subdir = temp_dir.path().join("tests");
        fs::create_dir(&test_subdir).expect("failed to create test subdir");

        // Create a file outside the test subdirectory but inside temp_dir
        let outside_file = temp_dir.path().join("outside.json");
        let mut file = File::create(&outside_file).expect("failed to create outside file");
        writeln!(file, "[]").expect("failed to write outside file");

        // Try to reference the file outside the test subdirectory via relative path
        let test = serde_json::json!({
            "request": request,
            "entities": "../outside.json",
            "decision": "deny",
            "reason": [],
            "num_errors": 0,
        });

        let result = CheckedTestCaseSeed {
            schema: None,
            test_file_dir: test_subdir.as_path(),
        }
        .deserialize(test.into_deserializer());

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("outside of the test file directory"));
    }

    #[test]
    fn entities_from_file_valid() {
        use std::fs::File;
        use std::io::Write;

        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });
        let test = serde_json::json!({
            "request": request,
            "entities": "entities.json",
            "decision": "deny",
            "reason": [],
            "num_errors": 0,
        });

        let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
        let entities_path = temp_dir.path().join("entities.json");
        let mut file = File::create(&entities_path).expect("failed to create entities file");
        writeln!(file, "[]").expect("failed to write entities file");

        let result = CheckedTestCaseSeed {
            schema: None,
            test_file_dir: temp_dir.path(),
        }
        .deserialize(test.into_deserializer());

        assert!(result.is_ok());
        let test_case = result.unwrap();
        assert_eq!(test_case.reason, Vec::<String>::new());
        assert_eq!(test_case.num_errors, 0);
    }

    #[test]
    fn entities_from_inline_json() {
        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });
        let test = serde_json::json!({
            "request": request,
            "entities": [],
            "decision": "deny",
            "reason": [],
            "num_errors": 0,
        });

        let result = CheckedTestCaseSeed {
            schema: None,
            test_file_dir: &std::path::Path::new("."),
        }
        .deserialize(test.into_deserializer());

        assert!(result.is_ok());
        let test_case = result.unwrap();
        assert_eq!(test_case.reason, Vec::<String>::new());
        assert_eq!(test_case.num_errors, 0);
    }

    #[test]
    fn entities_from_inline_json_with_schema() {
        let request = serde_json::json!({
            "principal": "User::\"alice\"",
            "action": "Action::\"view\"",
            "resource": "Photo::\"pic\"",
            "context": {},
        });
        let test = serde_json::json!({
            "request": request,
            "entities": [],
            "decision": "deny",
            "reason": [],
            "num_errors": 0,
        });

        let result = CheckedTestCaseSeed {
            schema: Some(&schema()),
            test_file_dir: &std::path::Path::new("."),
        }
        .deserialize(test.into_deserializer());

        assert!(result.is_ok());
    }
}
