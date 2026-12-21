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

//! Extension values in SymCC.

use std::str::FromStr;

use cedar_policy::EvaluationError;
use cedar_policy_core::ast::{Extension, Name, PartialValue, RestrictedExpr, Value, ValueKind};
use miette::Diagnostic;
use thiserror::Error;

use crate::err::IPError;
use crate::extension_types::datetime::DatetimeError;
use crate::extension_types::decimal::DecimalError;

use super::extension_types::datetime::{Datetime, Duration};
use super::extension_types::decimal::Decimal;
use super::extension_types::ipaddr::IPNet;
#[cfg(feature = "uint256")]
use super::extension_types::uint256::{Uint256, Uint256Error};

/// Internal representation of extension values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[expect(missing_docs, reason = "self-explanatory")]
pub enum Ext {
    Decimal {
        d: Decimal,
    },
    Ipaddr {
        ip: IPNet,
    },
    Datetime {
        dt: Datetime,
    },
    Duration {
        d: Duration,
    },
    #[cfg(feature = "uint256")]
    Uint256 {
        u: Uint256,
    },
}

/// Errors in [`Ext`] operations.
#[derive(Debug, Diagnostic, Error)]
pub enum ExtError {
    /// Failed to convert from the given [`Value`].
    #[error("fail to convert value to an extension term: {0}")]
    FromValue(Value),
    /// Failed to convert from the given [`RestrictedExpr`].
    #[error("fail to convert expression to an extension term: {0}")]
    FromRestrictedExpr(RestrictedExpr),
    /// Evaluation error when converting to a value.
    #[error("evaluation error when converting to value")]
    EvaluationError(#[from] EvaluationError),
    /// Extension function not found.
    #[error("extension function `{0}` not found")]
    ExtensionFunctionNotFound(String),
    /// Extension value evaluates to a partial value.
    #[error("extension function returned a partial value")]
    UnsupportedPartialValue,
    /// Failed to parse extension function name.
    #[error("failed to parse extension function name")]
    ExtensionFunctionParseError,
    /// Datetime error.
    #[error("datetime error")]
    DatetimeError(#[from] DatetimeError),
    /// Decimal error.
    #[error("decimal error")]
    DecimalError(#[from] DecimalError),
    /// IP error.
    #[error("IP error")]
    IPError(#[from] IPError),
    /// uint256 error.
    #[cfg(feature = "uint256")]
    #[error("uint256 error")]
    Uint256Error(#[from] Uint256Error),
}

impl Ext {
    /// Parses a `decimal` extension value from a string.
    pub fn parse_decimal(s: &str) -> Result<Ext, ExtError> {
        Ok(Decimal::from_str(s).map(|d| Ext::Decimal { d })?)
    }

    /// Parses a `datetime` extension value from a string.
    pub fn parse_datetime(s: &str) -> Result<Ext, ExtError> {
        Ok(Datetime::from_str(s).map(|dt| Ext::Datetime { dt })?)
    }

    /// Parses a `duration` extension value from a string.
    pub fn parse_duration(s: &str) -> Result<Ext, ExtError> {
        Ok(Duration::from_str(s).map(|d| Ext::Duration { d })?)
    }

    /// Parses an `ipaddr` extension value from a string.
    pub fn parse_ip(s: &str) -> Result<Ext, ExtError> {
        Ok(IPNet::from_str(s).map(|ip| Ext::Ipaddr { ip })?)
    }

    /// Parses a `uint256` extension value from a string.
    #[cfg(feature = "uint256")]
    pub fn parse_uint256(s: &str) -> Result<Ext, ExtError> {
        Ok(Uint256::from_str(s).map(|u| Ext::Uint256 { u })?)
    }
}

impl Ext {
    /// Helper function to convert a [`RestrictedExpr`] to an [`Ext`].
    fn from_ext_value(rexp: &RestrictedExpr) -> Option<Self> {
        let (name, args) = rexp.as_extn_fn_call()?;
        let args = args.collect::<Vec<_>>();

        // Recover the string representation of supported extension values
        // and then convert them to corresponding `Term`s.
        match (name.as_ref().to_string().as_str(), args.as_slice()) {
            ("decimal", &[arg]) => Self::parse_decimal(arg.as_string()?.as_str()).ok(),
            ("duration", &[arg]) => Self::parse_duration(arg.as_string()?.as_str()).ok(),
            ("datetime", &[arg]) => Self::parse_datetime(arg.as_string()?.as_str()).ok(),
            // A `datetime` value is sometimes represented as `datetime(<epoch>).offset(<...>)`
            ("offset", &[arg1, arg2]) => {
                let (arg1_name, arg1_args) = arg1.as_extn_fn_call()?;
                let (arg2_name, arg2_args) = arg2.as_extn_fn_call()?;
                let arg1_args = arg1_args.collect::<Vec<_>>();
                let arg2_args = arg2_args.collect::<Vec<_>>();
                if arg1_name.as_ref().to_string() != "datetime"
                    || arg1_args.len() != 1
                    || arg2_name.as_ref().to_string() != "duration"
                    || arg2_args.len() != 1
                {
                    return None;
                }

                #[expect(
                    clippy::indexing_slicing,
                    reason = "arg1_args.len() == 1 thus indexing by 0 should not panic"
                )]
                let dt = Datetime::from_str(arg1_args[0].as_string()?.as_str()).ok()?;
                #[expect(
                    clippy::indexing_slicing,
                    reason = "arg2_args.len() == 1 thus indexing by 0 should not panic"
                )]
                let d = Duration::from_str(arg2_args[0].as_string()?.as_str()).ok()?;
                Some(Ext::Datetime { dt: dt.offset(&d)? })
            }
            ("ip", &[arg]) => Self::parse_ip(arg.as_string()?.as_str()).ok(),
            #[cfg(feature = "uint256")]
            ("uint256", &[arg]) => Self::parse_uint256(arg.as_string()?.as_str()).ok(),
            _ => None,
        }
    }
}

/// Rust SymCC and Rust Cedar use different representations
/// of extension values (whereas the Lean model uses the same),
/// so we need these utility functions to convert between them.
impl TryFrom<&RestrictedExpr> for Ext {
    type Error = ExtError;

    fn try_from(rexp: &RestrictedExpr) -> Result<Self, Self::Error> {
        Self::from_ext_value(rexp).ok_or_else(|| ExtError::FromRestrictedExpr(rexp.clone()))
    }
}

impl TryFrom<&Value> for Ext {
    type Error = ExtError;

    fn try_from(v: &Value) -> Result<Self, Self::Error> {
        let ValueKind::ExtensionValue(ext) = v.value_kind() else {
            return Err(ExtError::FromValue(v.clone()));
        };
        let rexp = RestrictedExpr::from(ext.as_ref().clone());
        Self::from_ext_value(&rexp).ok_or_else(|| ExtError::FromValue(v.clone()))
    }
}

/// A utility function to call an extension function
fn call_extension_func(ext: &Extension, name: &str, args: &[Value]) -> Result<Value, ExtError> {
    let name = Name::parse_unqualified_name(name).or(Err(ExtError::ExtensionFunctionParseError))?;
    match ext
        .get_func(&name)
        .ok_or_else(|| ExtError::ExtensionFunctionNotFound(name.to_string()))?
        .call(args)?
    {
        PartialValue::Value(v) => Ok(v),
        _ => Err(ExtError::UnsupportedPartialValue),
    }
}

impl TryFrom<&Ext> for Value {
    type Error = ExtError;

    fn try_from(ext: &Ext) -> Result<Self, Self::Error> {
        use cedar_policy_core::extensions::{datetime, decimal, ipaddr};
        match ext {
            Ext::Decimal { d } => {
                call_extension_func(&decimal::extension(), "decimal", &[format!("{}", d).into()])
            }
            Ext::Datetime { dt } => {
                // First construct `datetime("1970-01-01")`
                let epoch = call_extension_func(
                    &datetime::extension(),
                    "datetime",
                    &["1970-01-01".into()],
                )?;
                // Then construct the actual datetime as an offset duration
                let offset: i64 = dt.into();
                let offset = call_extension_func(
                    &datetime::extension(),
                    "duration",
                    &[format!("{}ms", offset).into()],
                )?;
                // Finally call the offset function to construct the right datetime value
                call_extension_func(&datetime::extension(), "offset", &[epoch, offset])
            }
            Ext::Duration { d } => {
                let offset: i64 = d.into();
                call_extension_func(
                    &datetime::extension(),
                    "duration",
                    &[format!("{}ms", offset).into()],
                )
            }
            Ext::Ipaddr { ip } => {
                call_extension_func(&ipaddr::extension(), "ip", &[format!("{}", ip).into()])
            }
            #[cfg(feature = "uint256")]
            Ext::Uint256 { u } => call_extension_func(
                &cedar_policy_core::extensions::uint256::extension(),
                "uint256",
                &[u.to_string().into()],
            ),
        }
    }
}
