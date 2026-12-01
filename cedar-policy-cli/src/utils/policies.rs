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

use cedar_policy::{Policy, PolicyId, PolicySet, Template};
use clap::{Args, ValueEnum};
use miette::{miette, IntoDiagnostic, NamedSource, Report, Result, WrapErr};
use std::{collections::HashSet, path::Path, str::FromStr};

use crate::{
    add_template_links_to_set, add_template_links_to_set_if_exists, read_from_file_or_stdin,
};

/// This struct contains the arguments that together specify an input policy or policy set.
#[derive(Args, Debug)]
pub struct PoliciesArgs {
    /// File containing the static Cedar policies and/or templates. If not provided, read policies from stdin.
    #[arg(short, long = "policies", value_name = "FILE")]
    pub policies_file: Option<String>,
    /// Format of policies in the `--policies` file
    #[arg(long = "policy-format", default_value_t, value_enum)]
    pub policy_format: PolicyFormat,
    /// File containing template-linked policies
    #[arg(short = 'k', long = "template-linked", value_name = "FILE")]
    pub template_linked_file: Option<String>,
}

impl PoliciesArgs {
    /// Turn this `PoliciesArgs` into the appropriate `PolicySet` object
    pub(crate) fn get_policy_set(&self) -> Result<PolicySet> {
        let mut pset = self.get_static_policies_and_templates()?;
        if let Some(links_filename) = self.template_linked_file.as_ref() {
            add_template_links_to_set(links_filename, &mut pset)?;
        }
        Ok(pset)
    }

    /// Like `get_policy_set`, but allows a missing template-linked file. Used
    /// by the `link` command which creates the file if needed.
    pub(crate) fn get_policy_set_allow_missing_links(&self) -> Result<PolicySet> {
        let mut pset = self.get_static_policies_and_templates()?;
        if let Some(links_filename) = self.template_linked_file.as_ref() {
            add_template_links_to_set_if_exists(links_filename, &mut pset)?;
        }
        Ok(pset)
    }

    /// Read static policies and templates  from `self.policies_file`.
    /// Does _not_ load template links.
    fn get_static_policies_and_templates(&self) -> Result<PolicySet> {
        match self.policy_format {
            PolicyFormat::Cedar => read_cedar_policy_set(self.policies_file.as_ref()),
            PolicyFormat::Json => read_json_policy_set(self.policies_file.as_ref()),
        }
    }
}

/// This struct contains the arguments that together specify an input policy or policy set,
/// for commands where policies are optional.
#[derive(Args, Debug)]
pub struct OptionalPoliciesArgs {
    /// File containing static Cedar policies and/or templates
    #[arg(short, long = "policies", value_name = "FILE")]
    pub policies_file: Option<String>,
    /// Format of policies in the `--policies` file
    #[arg(long = "policy-format", default_value_t, value_enum)]
    pub policy_format: PolicyFormat,
    /// File containing template-linked policies. Ignored if `--policies` is not
    /// present (because in that case there are no templates to link against)
    #[arg(short = 'k', long = "template-linked", value_name = "FILE")]
    pub template_linked_file: Option<String>,
}

impl OptionalPoliciesArgs {
    /// Turn this `OptionalPoliciesArgs` into the appropriate `PolicySet`
    /// object, or `None` if no policies were provided
    pub(crate) fn get_policy_set(&self) -> Result<Option<PolicySet>> {
        match &self.policies_file {
            None => Ok(None),
            Some(policies_file) => {
                let pargs = PoliciesArgs {
                    policies_file: Some(policies_file.clone()),
                    policy_format: self.policy_format,
                    template_linked_file: self.template_linked_file.clone(),
                };
                pargs.get_policy_set().map(Some)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum PolicyFormat {
    /// The standard Cedar policy format, documented at <https://docs.cedarpolicy.com/policies/syntax-policy.html>
    #[default]
    Cedar,
    /// Cedar's JSON policy format, documented at <https://docs.cedarpolicy.com/policies/json-format.html>
    Json,
}

/// Read a policy set, in Cedar syntax, from the file given in `filename`,
/// or from stdin if `filename` is `None`.
pub(crate) fn read_cedar_policy_set(
    filename: Option<impl AsRef<Path> + std::marker::Copy>,
) -> Result<PolicySet> {
    let context = "policy set";
    let ps_str = read_from_file_or_stdin(filename.as_ref(), context)?;
    let ps = PolicySet::from_str(&ps_str)
        .wrap_err_with(|| format!("failed to parse {context}"))
        .map_err(|err| {
            let name = filename.map_or_else(
                || "<stdin>".to_owned(),
                |n| n.as_ref().display().to_string(),
            );
            err.with_source_code(NamedSource::new(name, ps_str))
        })?;
    rename_from_id_annotation(&ps)
}

/// Read a policy set, static policy or policy template, in Cedar JSON (EST) syntax, from the file given
/// in `filename`, or from stdin if `filename` is `None`.
pub(crate) fn read_json_policy_set(
    filename: Option<impl AsRef<Path> + std::marker::Copy>,
) -> Result<PolicySet> {
    let context = "JSON policy";
    let json_source = read_from_file_or_stdin(filename.as_ref(), context)?;
    let json = serde_json::from_str::<serde_json::Value>(&json_source)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to parse {context}"))?;
    let policy_type = get_json_policy_type(&json)?;

    let add_json_source = |report: Report| {
        let name = filename.map_or_else(
            || "<stdin>".to_owned(),
            |n| n.as_ref().display().to_string(),
        );
        report.with_source_code(NamedSource::new(name, json_source.clone()))
    };

    match policy_type {
        JsonPolicyType::SinglePolicy => match Policy::from_json(None, json.clone()) {
            Ok(policy) => PolicySet::from_policies([policy])
                .wrap_err_with(|| format!("failed to create policy set from {context}")),
            Err(_) => {
                let template = Template::from_json(None, json)
                    .wrap_err_with(|| format!("failed to parse {context}"))
                    .map_err(add_json_source)?;
                let mut ps = PolicySet::new();
                ps.add_template(template)?;
                Ok(ps)
            }
        },
        JsonPolicyType::PolicySet => PolicySet::from_json_value(json)
            .wrap_err_with(|| format!("failed to create policy set from {context}"))
            .map_err(add_json_source),
    }
}

fn get_json_policy_type(json: &serde_json::Value) -> Result<JsonPolicyType> {
    let policy_set_properties = ["staticPolicies", "templates", "templateLinks"];
    let policy_properties = ["action", "effect", "principal", "resource", "conditions"];

    let json_has_property = |p| json.get(p).is_some();
    let has_any_policy_set_property = policy_set_properties.iter().any(json_has_property);
    let has_any_policy_property = policy_properties.iter().any(json_has_property);

    match (has_any_policy_set_property, has_any_policy_property) {
        (false, false) => Err(miette!("cannot determine if json policy is a single policy or a policy set. Found no matching properties from either format")),
        (true, true) => Err(miette!("cannot determine if json policy is a single policy or a policy set. Found matching properties from both formats")),
        (true, _) => Ok(JsonPolicyType::PolicySet),
        (_, true) => Ok(JsonPolicyType::SinglePolicy),
    }
}

enum JsonPolicyType {
    SinglePolicy,
    PolicySet,
}

/// Renames policies and templates based on (@id("new_id") annotation.
/// If no such annotation exists, it keeps the current id, unless that id is
/// also requested by an `@id` annotation, in which case it gets a fresh id.
///
/// This will rename template-linked policies to the id of their template, which may
/// cause id conflicts, so only call this function before instancing
/// templates into the policy set.
fn rename_from_id_annotation(ps: &PolicySet) -> Result<PolicySet> {
    let annotated_ids: HashSet<PolicyId> = ps
        .templates()
        .filter_map(|t| t.annotation("id"))
        .chain(ps.policies().filter_map(|p| p.annotation("id")))
        .map(PolicyId::new)
        .collect();
    // Ids that are in use after renaming: every `@id` value, and every id kept
    // by an unannotated policy or template. A fresh id must avoid all of them,
    // and ids generated earlier, whatever the order of the policies.
    let mut taken: HashSet<PolicyId> = annotated_ids.clone();
    taken.extend(
        ps.templates()
            .filter(|t| t.annotation("id").is_none())
            .map(|t| t.id().clone())
            .chain(
                ps.policies()
                    .filter(|p| p.annotation("id").is_none())
                    .map(|p| p.id().clone()),
            )
            .filter(|id| !annotated_ids.contains(id)),
    );
    let mut next_index = 0usize;
    let mut new_id = |annotation: Option<&str>, id: &PolicyId| match annotation {
        Some(anno) => PolicyId::new(anno),
        None if annotated_ids.contains(id) => loop {
            let fresh_id = PolicyId::new(format!("policy{next_index}"));
            next_index += 1;
            if taken.insert(fresh_id.clone()) {
                break fresh_id;
            }
        },
        None => id.clone(),
    };
    let mut new_ps = PolicySet::new();
    for t in ps.templates() {
        new_ps
            .add_template(t.new_id(new_id(t.annotation("id"), t.id())))
            .wrap_err("failed to add template to policy set")?;
    }
    for p in ps.policies() {
        new_ps
            .add(p.new_id(new_id(p.annotation("id"), p.id())))
            .wrap_err("failed to add policy to policy set")?;
    }
    Ok(new_ps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_utils::{render_err, TEMPFILE_FILTER};
    use cedar_policy::Effect;
    use std::io::Write;

    #[test]
    fn cedar_policy_from_file_parse_error() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(b"not a valid policy").unwrap();
        let err = read_cedar_policy_set(Some(f.path())).unwrap_err();
        insta::with_settings!({filters => vec![TEMPFILE_FILTER]}, {
            insta::assert_snapshot!(render_err(&err), @r"
             × failed to parse policy set
             ╰─▶ unexpected token `a`
              ╭────
            1 │ not a valid policy
              ·     ┬
              ·     ╰── expected `(`
              ╰────
            ");
        });
    }

    /// Read `policies` as a Cedar policy set and return the ids, sorted
    fn policy_ids(policies: &str) -> Vec<String> {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(policies.as_bytes()).unwrap();
        let ps = read_cedar_policy_set(Some(f.path())).unwrap();
        let mut ids: Vec<String> = ps
            .templates()
            .map(|t| t.id().to_string())
            .chain(ps.policies().map(|p| p.id().to_string()))
            .collect();
        ids.sort();
        ids
    }

    #[test]
    fn id_annotation_equal_to_generated_id() {
        // The second policy is parsed as `policy1`, the id the first one asks for.
        // It gets the first id not in use, `policy0`, which the first policy gave up.
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(
            br#"@id("policy1") permit(principal, action, resource);
forbid(principal, action, resource);"#,
        )
        .unwrap();
        let ps = read_cedar_policy_set(Some(f.path())).unwrap();
        let ids: Vec<(String, Effect)> = ps
            .policies()
            .map(|p| (p.id().to_string(), p.effect()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("policy1".to_owned(), Effect::Permit),
                ("policy0".to_owned(), Effect::Forbid)
            ]
        );

        // In the other order there is no conflict and the generated id is kept
        assert_eq!(
            policy_ids(
                r#"forbid(principal, action, resource);
@id("policy1") permit(principal, action, resource);"#
            ),
            vec!["policy0", "policy1"]
        );
    }

    #[test]
    fn id_annotation_fresh_id_avoids_other_ids() {
        // The template is parsed as `policy0`, which an annotation takes. The first
        // unused id is `policy1`; `policy3` is taken by an annotation.
        assert_eq!(
            policy_ids(
                r#"permit(principal == ?principal, action, resource);
@id("policy0") permit(principal, action, resource);
@id("policy3") permit(principal, action, resource);"#
            ),
            vec!["policy0", "policy1", "policy3"]
        );
    }

    #[test]
    fn id_annotation_fresh_ids_are_unique() {
        // `policy0`, `policy1` are unannotated and collide with annotations;
        // `policy2` is kept by the third policy. Fresh ids must skip it and
        // each other, whatever the policy order.
        assert_eq!(
            policy_ids(
                r#"permit(principal, action, resource);
permit(principal, action, resource);
permit(principal, action, resource);
@id("policy0") permit(principal, action, resource);
@id("policy1") permit(principal, action, resource);"#
            ),
            vec!["policy0", "policy1", "policy2", "policy3", "policy4"]
        );
        assert_eq!(
            policy_ids(
                r#"@id("policy0") permit(principal, action, resource);
@id("policy1") permit(principal, action, resource);
permit(principal, action, resource);
permit(principal, action, resource);
permit(principal, action, resource);"#
            ),
            vec!["policy0", "policy1", "policy2", "policy3", "policy4"]
        );
    }

    #[test]
    fn id_annotation_duplicate() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(
            br#"@id("a") permit(principal, action, resource);
@id("a") forbid(principal, action, resource);"#,
        )
        .unwrap();
        let err = read_cedar_policy_set(Some(f.path())).unwrap_err();
        insta::with_settings!({filters => vec![TEMPFILE_FILTER]}, {
            insta::assert_snapshot!(render_err(&err), @"
            × failed to add policy to policy set
            ╰─▶ duplicate template or policy id `a`
            ");
        });
    }

    #[test]
    fn json_policy_from_file_invalid_json() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(b"not json at all").unwrap();
        let err = read_json_policy_set(Some(f.path())).unwrap_err();
        insta::with_settings!({filters => vec![TEMPFILE_FILTER]}, {
            insta::assert_snapshot!(render_err(&err), @"
            × failed to parse JSON policy
            ╰─▶ expected ident at line 1 column 2
            ");
        });
    }

    #[test]
    fn json_policy_from_file_bad_policy() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        // Valid JSON with policy properties, but invalid policy content —
        // hits the Template::from_json fallback and the wrap_err "failed to parse" path
        f.write_all(br#"{"effect":"permit","principal":{"op":"bogus"},"action":{"op":"All"},"resource":{"op":"All"},"conditions":[]}"#).unwrap();
        let err = read_json_policy_set(Some(f.path())).unwrap_err();
        insta::with_settings!({filters => vec![TEMPFILE_FILTER]}, {
            insta::assert_snapshot!(render_err(&err), @r#"
            × failed to parse JSON policy
            ├─▶ error deserializing a policy/template from JSON
            ╰─▶ unknown variant `bogus`, expected one of `All`, `all`, `==`, `in`, `is`
            "#);
        });
    }
}
