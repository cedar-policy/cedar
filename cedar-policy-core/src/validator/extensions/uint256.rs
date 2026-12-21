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
//! Type information for the experimental `uint256` extension.

use crate::ast::{Expr, ExprKind, Literal, Name};
use crate::extensions::uint256;
use crate::validator::extension_schema::{
    ArgumentValidationError, ExtensionFunctionType, ExtensionSchema,
};
use crate::validator::types::Type;
use itertools::Itertools;
use miette::Diagnostic;

use super::eval_extension_constructor;

/// Construct the extension schema.
///
/// The extension has a single function, the `uint256(String)` constructor, and
/// registers `uint256` as a type supporting the overloaded comparison
/// operators `<`, `<=`, `>` and `>=`.
pub fn extension_schema() -> ExtensionSchema {
    let uint256_ext = uint256::extension();
    let uint256_ty = Type::extension(uint256_ext.name().clone());

    let fun_tys = uint256_ext.funcs().map(|f| {
        debug_assert!(f.is_single_arg_constructor());
        debug_assert!(f
            .return_type()
            .is_some_and(|ty| uint256_ty.is_consistent_with(ty)));
        let fname = f.name().clone();
        ExtensionFunctionType::new(
            f.name().clone(),
            vec![Type::primitive_string()],
            uint256_ty.clone(),
            Some(Box::new(move |args| {
                validate_uint256_string(fname.clone(), args)
            })),
            false,
        )
    });
    ExtensionSchema::new(
        uint256_ext.name().clone(),
        fun_tys,
        [uint256_ext.name().clone()],
    )
}

/// Extra validation step for the `uint256` function.
/// Note we already checked that `exprs` contains correct number of arguments,
/// these arguments have the correct types, and that they are all literals.
fn validate_uint256_string(
    uint256_constructor_name: Name,
    exprs: &[Expr],
) -> Result<(), ArgumentValidationError> {
    match exprs.iter().exactly_one().map(|a| a.expr_kind()) {
        Ok(ExprKind::Lit(lit_arg @ Literal::String(s))) => {
            match eval_extension_constructor(uint256_constructor_name, s.clone()) {
                Ok(_) => Ok(()),
                Err(err) => Err(ArgumentValidationError::new(
                    format!("failed to parse as a uint256 value: `{lit_arg}`"),
                    err.help().map(|h| h.to_string()),
                )),
            }
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    // Ensures that `extension_schema()` does not panic and registers the
    // type for operator overloading
    #[test]
    fn extension_schema_correctness() {
        let schema = extension_schema();
        assert_eq!(schema.function_types().count(), 1);
        assert_eq!(
            schema
                .types_with_operator_overloading()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["uint256".to_string()]
        );
    }
}
