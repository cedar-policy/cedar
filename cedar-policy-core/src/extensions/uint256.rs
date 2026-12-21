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

//! This module contains the Cedar `uint256` extension: unsigned 256-bit
//! integers that support the comparison operators `==`, `!=`, `<`, `<=`, `>`
//! and `>=`, and no arithmetic.
//!
//! This extension is experimental and is enabled by the `uint256` feature.

use crate::ast::{
    CallStyle, Extension, ExtensionFunction, ExtensionOutputValue, ExtensionValue, Name,
    RepresentableExtensionValue, RestrictedExpr, Value, ValueKind,
};
use crate::entities::SchemaType;
use crate::evaluator;

use miette::Diagnostic;
use std::sync::Arc;
use thiserror::Error;

/// Name of the extension, its only constructor, and its type.
const EXTENSION_NAME: &str = "uint256";

/// Help text describing the accepted string forms.
const VALID_UINT256_HELP: &str =
    "a uint256 string is decimal digits like `1000`, or `0x` followed by hex digits like `0x3e8`";

/// Help text describing the accepted range.
const UINT256_RANGE_HELP: &str = "the value must be in range 0 to 2^256-1";

#[expect(clippy::expect_used, reason = "The `Name` here is valid")]
pub(crate) mod constants {
    use super::EXTENSION_NAME;
    use crate::ast::Name;
    use std::sync::LazyLock;

    /// The name of the `uint256` constructor, which is also the name of the type
    pub static UINT256_FROM_STR_NAME: LazyLock<Name> = LazyLock::new(|| {
        Name::parse_unqualified_name(EXTENSION_NAME).expect("should be a valid identifier")
    });
}

/// An unsigned 256-bit integer.
///
/// The value is stored as four 64-bit limbs, most significant limb first, so
/// that the derived lexicographic `Ord` is numeric order and the derived `Eq`
/// is numeric equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Uint256 {
    limbs: [u64; 4],
}

/// Potential errors when constructing `uint256` values. These are converted
/// to `evaluator::EvaluationError::FailedExtensionFunctionExecution` before
/// being reported to users.
#[derive(Debug, Diagnostic, Error, PartialEq, Eq)]
enum Error {
    /// The string is not decimal digits or `0x` followed by hex digits
    #[error("`{0}` is not a well-formed uint256 value")]
    #[diagnostic(help("{VALID_UINT256_HELP}"))]
    FailedParse(String),

    /// The string is a `-` followed by a well-formed (possibly too large) value
    #[error("`{0}` is negative")]
    #[diagnostic(help("uint256 values are unsigned; {UINT256_RANGE_HELP}"))]
    Negative(String),

    /// The value is 2^256 or more
    #[error("`{0}` is out of range for uint256")]
    #[diagnostic(help("{UINT256_RANGE_HELP}"))]
    Overflow(String),
}

/// The largest power of ten that fits in a `u64`, used to print in chunks.
const TEN_POW_19: u64 = 10_000_000_000_000_000_000;
/// Significant decimal digits of 2^256 - 1: a decimal value with more is out
/// of range.
const MAX_DECIMAL_DIGITS: usize = 78;
/// Significant hex digits of 2^256 - 1: a hex value with more is out of range.
const MAX_HEX_DIGITS: usize = 64;

/// Split a `u128` into its high and low 64-bit halves.
#[expect(
    clippy::cast_possible_truncation,
    reason = "truncation is the intent: each half is masked or shifted to 64 bits first"
)]
fn split(wide: u128) -> (u64, u64) {
    ((wide >> 64) as u64, wide as u64)
}

impl Uint256 {
    /// The value zero
    const ZERO: Self = Self { limbs: [0; 4] };

    /// The Cedar typename of `uint256` values
    fn typename() -> Name {
        constants::UINT256_FROM_STR_NAME.clone()
    }

    /// Computes `self * mul + add`, or `None` if the result is 2^256 or more.
    fn checked_mul_add(self, mul: u64, add: u64) -> Option<Self> {
        let mut limbs = self.limbs;
        let mut carry = add;
        // least significant limb first
        for limb in limbs.iter_mut().rev() {
            let (hi, lo) = split(u128::from(*limb) * u128::from(mul) + u128::from(carry));
            *limb = lo;
            carry = hi;
        }
        (carry == 0).then_some(Self { limbs })
    }

    /// Computes `(self / divisor, self % divisor)` for a non-zero `divisor`.
    fn div_rem_u64(self, divisor: std::num::NonZeroU64) -> (Self, u64) {
        let divisor = u128::from(divisor.get());
        let mut limbs = self.limbs;
        let mut rem: u64 = 0;
        // most significant limb first
        for limb in &mut limbs {
            let acc = (u128::from(rem) << 64) | u128::from(*limb);
            // `rem < divisor`, so `acc / divisor < 2^64` and `acc % divisor < 2^64`
            let ((_, quot), (_, r)) = (split(acc / divisor), split(acc % divisor));
            *limb = quot;
            rem = r;
        }
        (Self { limbs }, rem)
    }

    /// Parse a `uint256` from its string form.
    ///
    /// The accepted forms are one or more ASCII decimal digits, or `0x`
    /// (lowercase `x`) followed by one or more ASCII hex digits of either case.
    /// Leading zeros are allowed in both forms. There is no sign, separator,
    /// whitespace, decimal point or exponent. The value must be at most
    /// 2^256-1; larger values are errors, never wrapped or truncated.
    fn from_str(s: &str) -> Result<Self, Error> {
        match s.strip_prefix('-') {
            // A `-` before an otherwise well-formed (possibly too large)
            // value is reported as negative; anything else after a `-`
            // (including another `-`) is malformed
            Some(rest) => Err(match Self::parse_unsigned(rest, s) {
                Ok(_) | Err(Error::Overflow(_)) => Error::Negative(s.to_owned()),
                Err(_) => Error::FailedParse(s.to_owned()),
            }),
            None => Self::parse_unsigned(s, s),
        }
    }

    /// Parse `body`, which has no sign, reporting errors against the whole
    /// input `s`. Every character is checked before any digit is accumulated,
    /// so a malformed string is reported as malformed even when its leading
    /// digits already exceed the range. The check reads the borrowed string
    /// in place, and leading zeros (any number of them) are skipped rather
    /// than accumulated, so the work beyond that check is bounded by the
    /// number of significant digits.
    fn parse_unsigned(body: &str, s: &str) -> Result<Self, Error> {
        let (digits, radix, max_significant) = match body.strip_prefix("0x") {
            Some(hex) => (hex, 16, MAX_HEX_DIGITS),
            None => (body, 10, MAX_DECIMAL_DIGITS),
        };
        // `is_digit` accepts only ASCII digits (and, for radix 16, ASCII
        // letters `a-f` and `A-F`), never other Unicode digits; checking
        // bytes rejects every byte of a multi-byte character the same way
        if digits.is_empty() || !digits.bytes().all(|b| char::from(b).is_digit(radix)) {
            return Err(Error::FailedParse(s.to_owned()));
        }
        let significant = digits.trim_start_matches('0');
        // more significant digits than 2^256 - 1 has means a value of at
        // least 10^78 (or 16^64 = 2^256): out of range, as accumulating the
        // digits would find
        if significant.len() > max_significant {
            return Err(Error::Overflow(s.to_owned()));
        }
        significant.bytes().try_fold(Self::ZERO, |acc, b| {
            // every byte was checked above, so this is always `Some`
            let digit = char::from(b)
                .to_digit(radix)
                .ok_or_else(|| Error::FailedParse(s.to_owned()))?;
            acc.checked_mul_add(u64::from(radix), u64::from(digit))
                .ok_or_else(|| Error::Overflow(s.to_owned()))
        })
    }
}

impl std::fmt::Display for Uint256 {
    /// Formats the value in canonical decimal form, without leading zeros.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // this `expect()` is evaluated at compile time because this is a `const`
        const DIVISOR: std::num::NonZeroU64 =
            std::num::NonZeroU64::new(TEN_POW_19).expect("10^19 is not 0");
        // Collect base-10^19 chunks, least significant first.
        let mut chunks = Vec::with_capacity(4);
        let mut rest = *self;
        loop {
            let (quot, rem) = rest.div_rem_u64(DIVISOR);
            chunks.push(rem);
            if quot == Self::ZERO {
                break;
            }
            rest = quot;
        }
        let mut chunks = chunks.into_iter().rev();
        if let Some(first) = chunks.next() {
            write!(f, "{first}")?;
        }
        for chunk in chunks {
            write!(f, "{chunk:019}")?;
        }
        Ok(())
    }
}

impl ExtensionValue for Uint256 {
    fn typename(&self) -> Name {
        Self::typename()
    }
    fn supports_operator_overloading(&self) -> bool {
        true
    }
    /// The canonical representation of a [`Uint256`] is a call to the
    /// constructor on the canonical decimal string, whichever accepted form
    /// the value was constructed from.
    fn canonical_repr(&self) -> (Name, Vec<RestrictedExpr>) {
        (
            constants::UINT256_FROM_STR_NAME.clone(),
            vec![RestrictedExpr::val(self.to_string())],
        )
    }
}

/// Cedar function that constructs a `uint256` Cedar type from a Cedar string
fn uint256_from_str(arg: &Value) -> evaluator::Result<ExtensionOutputValue> {
    let str = arg.get_as_string()?;
    let value = Uint256::from_str(str.as_str()).map_err(|e| {
        evaluator::EvaluationError::failed_extension_function_application(
            constants::UINT256_FROM_STR_NAME.clone(),
            e.to_string(),
            None, // source loc will be added by the evaluator
            e.help().map(|h| h.to_string()),
        )
    })?;
    let arg_source_loc = arg.source_loc();
    let e = RepresentableExtensionValue::new(
        Arc::new(value),
        constants::UINT256_FROM_STR_NAME.clone(),
        vec![arg.clone().into()],
    );
    Ok(Value {
        value: ValueKind::ExtensionValue(Arc::new(e)),
        loc: arg_source_loc.cloned(), // follow the same convention as the `decimal` extension
    }
    .into())
}

/// Construct the extension
pub fn extension() -> Extension {
    Extension::new(
        constants::UINT256_FROM_STR_NAME.clone(),
        vec![ExtensionFunction::unary(
            constants::UINT256_FROM_STR_NAME.clone(),
            CallStyle::FunctionStyle,
            Box::new(uint256_from_str),
            SchemaType::Extension {
                name: Uint256::typename(),
            },
            SchemaType::String,
        )],
        [constants::UINT256_FROM_STR_NAME.clone()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Expr;
    use crate::evaluator::test::{basic_entities, basic_request};
    use crate::evaluator::{evaluation_errors, EvaluationError, Evaluator};
    use crate::extensions::Extensions;
    use crate::parser::parse_expr;
    use cool_asserts::assert_matches;
    use std::fmt::Write;

    /// 2^256 - 1, the largest uint256 value, in decimal.
    const MAX_DEC: &str =
        "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    /// 2^256, the smallest value out of uint256 range, in decimal.
    const MAX_PLUS_ONE_DEC: &str =
        "115792089237316195423570985008687907853269984665640564039457584007913129639936";

    fn parse(s: &str) -> Result<Uint256, Error> {
        Uint256::from_str(s)
    }

    fn from_u128(v: u128) -> Uint256 {
        let (hi, lo) = split(v);
        Uint256 {
            limbs: [0, 0, hi, lo],
        }
    }

    /// Deterministic pseudo-random sequence (SplitMix64), so tests are
    /// reproducible without a random-number dependency.
    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn rfc_examples() {
        assert_eq!(parse("0").unwrap(), Uint256::ZERO);
        assert_eq!(
            parse("10000000000000000000").unwrap(),
            from_u128(10_000_000_000_000_000_000)
        );
        assert_eq!(
            parse(MAX_DEC).unwrap(),
            Uint256 {
                limbs: [u64::MAX; 4]
            }
        );
        assert_eq!(
            parse("0x8ac7230489e80000").unwrap(),
            from_u128(10_000_000_000_000_000_000)
        );
        assert_eq!(parse("0x"), Err(Error::FailedParse("0x".into())));
        assert_eq!(
            parse(MAX_PLUS_ONE_DEC),
            Err(Error::Overflow(MAX_PLUS_ONE_DEC.into()))
        );
        assert_eq!(parse("-1"), Err(Error::Negative("-1".into())));
        for s in ["1.0", "1e18", "1_000", " 1"] {
            assert_eq!(parse(s), Err(Error::FailedParse(s.into())), "{s}");
        }
    }

    #[test]
    fn leading_zeros_and_hex_case() {
        assert_eq!(parse("007").unwrap(), from_u128(7));
        let padded = format!("0x{}0a", "0".repeat(62));
        assert_eq!(parse(&padded).unwrap(), from_u128(10));
        // more leading zeros than 256 bits worth of digits is still fine
        let long_padded = format!("{}{MAX_DEC}", "0".repeat(1000));
        assert_eq!(
            parse(&long_padded).unwrap(),
            Uint256 {
                limbs: [u64::MAX; 4]
            }
        );
        assert_eq!(parse("0xABCdef").unwrap(), from_u128(0x00ab_cdef));
        assert_eq!(parse("0x0").unwrap(), Uint256::ZERO);
        assert_eq!(parse("10").unwrap(), parse("0x0a").unwrap());
        assert_eq!(parse("0X10"), Err(Error::FailedParse("0X10".into())));
    }

    /// Zero padding is unlimited (RFC) and costs no limb arithmetic: a
    /// million leading zeros parse like none, in both forms, and keep every
    /// diagnostic.
    #[test]
    fn very_long_zero_padding() {
        let zeros = "0".repeat(1_000_000);
        assert_eq!(parse(&format!("{zeros}1")).unwrap(), from_u128(1));
        assert_eq!(parse(&zeros).unwrap(), Uint256::ZERO);
        assert_eq!(parse(&format!("0x{zeros}")).unwrap(), Uint256::ZERO);
        assert_eq!(parse(&format!("0x{zeros}ff")).unwrap(), from_u128(255));
        assert_eq!(
            parse(&format!("{zeros}{MAX_DEC}")).unwrap(),
            Uint256 {
                limbs: [u64::MAX; 4]
            }
        );
        let over = format!("{zeros}{MAX_PLUS_ONE_DEC}");
        assert_eq!(parse(&over), Err(Error::Overflow(over.clone())));
        let negative = format!("-{zeros}1");
        assert_eq!(parse(&negative), Err(Error::Negative(negative.clone())));
        let negative_over = format!("-{zeros}{MAX_PLUS_ONE_DEC}");
        assert_eq!(
            parse(&negative_over),
            Err(Error::Negative(negative_over.clone()))
        );
        let junk = format!("{zeros}x");
        assert_eq!(parse(&junk), Err(Error::FailedParse(junk.clone())));
    }

    #[test]
    fn range_boundaries() {
        let max_hex = format!("0x{}", "f".repeat(64));
        assert_eq!(
            parse(&max_hex).unwrap(),
            Uint256 {
                limbs: [u64::MAX; 4]
            }
        );
        let over_hex = format!("0x1{}", "0".repeat(64));
        assert_eq!(parse(&over_hex), Err(Error::Overflow(over_hex.clone())));
        // the carry out of the top limb is detected even when lower limbs are zero
        let over_hex2 = format!("0x{}", "f".repeat(65));
        assert_eq!(parse(&over_hex2), Err(Error::Overflow(over_hex2.clone())));
        // limb boundaries
        assert_eq!(
            parse("0x10000000000000000").unwrap(),
            Uint256 {
                limbs: [0, 0, 1, 0]
            }
        );
        assert_eq!(
            parse(&format!("0x1{}", "0".repeat(32))).unwrap(),
            Uint256 {
                limbs: [0, 1, 0, 0]
            }
        );
        assert_eq!(
            parse(&format!("0x1{}", "0".repeat(48))).unwrap(),
            Uint256 {
                limbs: [1, 0, 0, 0]
            }
        );
    }

    #[test]
    fn negative_inputs() {
        let below_minus_max = format!("-1{}", "0".repeat(78));
        for s in ["-1", "-0", "-0x1", below_minus_max.as_str()] {
            assert_eq!(parse(s), Err(Error::Negative(s.into())), "{s}");
        }
        // a `-` before something that is not a uint256 string is malformed
        let many_dashes = "-".repeat(100_000);
        for s in ["-", "--1", "-abc", "-0x", "- 1", many_dashes.as_str()] {
            assert_eq!(parse(s), Err(Error::FailedParse(s.into())), "{s}");
        }
        // malformed characters win over an out-of-range digit prefix
        let wide_then_junk = format!("1{}x", "0".repeat(78));
        let negative_wide_then_junk = format!("-{wide_then_junk}");
        let hex_wide_then_junk = format!("-0x1{}g", "0".repeat(64));
        for s in [
            &wide_then_junk,
            &negative_wide_then_junk,
            &hex_wide_then_junk,
        ] {
            assert_eq!(parse(s), Err(Error::FailedParse(s.clone())), "{s}");
        }
    }

    #[test]
    fn malformed_inputs() {
        for s in [
            "",
            "0x",
            "+1",
            " 1",
            "1 ",
            "1_000",
            "1.0",
            "1e18",
            "0x0x1",
            "\u{0663}",
            "0xg",
            "x10",
            "0x 1",
            "0b101",
            "1,000",
            "\u{ff11}",
            "0x\u{0661}",
        ] {
            assert_eq!(parse(s), Err(Error::FailedParse(s.into())), "{s:?}");
        }
    }

    #[test]
    fn display_round_trip_and_order() {
        assert_eq!(Uint256::ZERO.to_string(), "0");
        assert_eq!(parse(MAX_DEC).unwrap().to_string(), MAX_DEC);
        assert_eq!(parse("0x0a").unwrap().to_string(), "10");
        // chunk padding: 10^19 and 10^38 have internal zero chunks
        assert_eq!(
            parse("10000000000000000000").unwrap().to_string(),
            "10000000000000000000"
        );
        let ten_pow_38 = format!("1{}", "0".repeat(38));
        assert_eq!(parse(&ten_pow_38).unwrap().to_string(), ten_pow_38);

        // numeric order across limb boundaries
        let ordered = [
            "0",
            "1",
            "18446744073709551615",                    // 2^64 - 1
            "18446744073709551616",                    // 2^64
            "340282366920938463463374607431768211456", // 2^128
            "6277101735386680763835789423207666416102355444464034512896", // 2^192
            MAX_DEC,
        ];
        for pair in ordered.windows(2) {
            assert!(
                parse(pair[0]).unwrap() < parse(pair[1]).unwrap(),
                "{pair:?}"
            );
        }

        // agreement with u128 on random values, and round-trips on random 256-bit values
        let mut state = 42;
        for _ in 0..2000 {
            let a = (u128::from(splitmix64(&mut state)) << 64) | u128::from(splitmix64(&mut state));
            let b = (u128::from(splitmix64(&mut state)) << 64) | u128::from(splitmix64(&mut state));
            let (ua, ub) = (
                parse(&a.to_string()).unwrap(),
                parse(&b.to_string()).unwrap(),
            );
            assert_eq!(ua.cmp(&ub), a.cmp(&b));
            assert_eq!(ua.to_string(), a.to_string());
            assert_eq!(parse(&format!("0x{a:x}")).unwrap(), ua);

            let wide = Uint256 {
                limbs: std::array::from_fn(|_| splitmix64(&mut state)),
            };
            assert_eq!(parse(&wide.to_string()).unwrap(), wide);
            let hex = wide.limbs.iter().fold(String::new(), |mut acc, l| {
                write!(acc, "{l:016x}").unwrap();
                acc
            });
            assert_eq!(parse(&format!("0x{hex}")).unwrap(), wide);
        }
    }

    #[test]
    fn canonical_repr_is_decimal() {
        let (name, args) = parse("0xff").unwrap().canonical_repr();
        assert_eq!(name, Uint256::typename());
        assert_eq!(args, vec![RestrictedExpr::val("255")]);
    }

    /// this test just ensures that the right functions are marked constructors
    #[test]
    fn constructors() {
        let ext = extension();
        assert!(ext
            .get_func(&Uint256::typename())
            .expect("function should exist")
            .is_single_arg_constructor());
        assert_eq!(ext.funcs().count(), 1);
        assert_eq!(
            ext.types_with_operator_overloading().collect::<Vec<_>>(),
            vec![&Uint256::typename()]
        );
    }

    fn eval_str(src: &str) -> evaluator::Result<Value> {
        let ext_array = [extension()];
        let exts = Extensions::specific_extensions(&ext_array).unwrap();
        let request = basic_request();
        let entities = basic_entities();
        let eval = Evaluator::new(request, &entities, &exts);
        eval.interpret_static_policy(&parse_expr(src).expect("parsing error"))
    }

    #[track_caller]
    fn assert_bool(src: &str, expected: bool) {
        assert_eq!(eval_str(src), Ok(Value::from(expected)), "{src}");
    }

    #[test]
    fn construction_errors_name_the_extension() {
        for src in [
            r#"uint256("-1")"#,
            r#"uint256("1.0")"#,
            &format!(r#"uint256("{MAX_PLUS_ONE_DEC}")"#),
        ] {
            assert_matches!(eval_str(src), Err(EvaluationError::FailedExtensionFunctionExecution(
                evaluation_errors::ExtensionFunctionExecutionError { extension_name, .. }
            )) => assert_eq!(extension_name, Uint256::typename()));
        }
        // the argument must be a string
        assert_matches!(eval_str("uint256(1)"), Err(EvaluationError::TypeError(_)));
    }

    #[test]
    fn comparison_operators() {
        let cases = [
            ("0", "0x0", [true, false, false, true, false, true]),
            ("1", "2", [false, true, true, true, false, false]),
            ("2", "1", [false, true, false, false, true, true]),
            ("007", "0x7", [true, false, false, true, false, true]),
            (
                "18446744073709551616", // 2^64
                "0xffffffffffffffff",   // 2^64 - 1
                [false, true, false, false, true, true],
            ),
            (MAX_DEC, "0", [false, true, false, false, true, true]),
        ];
        for (a, b, [eq, ne, lt, le, gt, ge]) in cases {
            let (a, b) = (format!(r#"uint256("{a}")"#), format!(r#"uint256("{b}")"#));
            assert_bool(&format!("{a} == {b}"), eq);
            assert_bool(&format!("{a} != {b}"), ne);
            assert_bool(&format!("{a} < {b}"), lt);
            assert_bool(&format!("{a} <= {b}"), le);
            assert_bool(&format!("{a} > {b}"), gt);
            assert_bool(&format!("{a} >= {b}"), ge);
        }
    }

    #[test]
    fn no_mixed_comparisons_or_arithmetic() {
        let u = r#"uint256("1")"#;
        for src in [
            format!("{u} < 1"),
            format!("1 < {u}"),
            format!("{u} <= 1"),
            format!(r#"{u} < "1""#),
            format!(r#""1" < {u}"#),
            format!("{u} + {u}"),
            format!("{u} - 1"),
            format!("{u} * 2"),
            format!("-{u}"),
        ] {
            assert_matches!(eval_str(&src), Err(EvaluationError::TypeError(_)), "{src}");
        }
        // `==` is total: values of different types are never equal
        assert_bool(&format!("{u} == 1"), false);
        assert_bool(&format!(r#"{u} == "1""#), false);
        assert_bool(&format!("{u} != 1"), true);
    }

    #[cfg(all(feature = "decimal", feature = "datetime"))]
    #[test]
    fn no_comparison_with_other_extension_types() {
        let exts = Extensions::all_available();
        let request = basic_request();
        let entities = basic_entities();
        let eval = Evaluator::new(request, &entities, exts);
        let u = r#"uint256("1")"#;
        for src in [
            format!(r#"{u} < decimal("1.0")"#),
            format!(r#"decimal("1.0") < {u}"#),
            format!(r#"{u} < datetime("2024-01-01")"#),
            format!(r#"duration("1ms") <= {u}"#),
        ] {
            let expr: Expr = parse_expr(&src).expect("parsing error");
            assert_matches!(
                eval.interpret_static_policy(&expr),
                Err(EvaluationError::TypeError(_)),
                "{src}"
            );
        }
        assert_eq!(
            eval.interpret_static_policy(
                &parse_expr(&format!(r#"{u} == decimal("1.0")"#)).unwrap()
            ),
            Ok(Value::from(false))
        );
    }
}
