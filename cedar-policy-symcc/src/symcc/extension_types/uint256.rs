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

//! This module defines Cedar `uint256` values (RFC 117): unsigned 256-bit
//! integers, compared with `bvult`/`bvule` and with no arithmetic.
//!
//! The parser mirrors the one in `cedar-policy-core` (and, in future, the
//! Lean model): it must accept exactly the same strings and produce the same
//! values, which `tests::agrees_with_cedar_policy_core` checks.

use std::str::FromStr;

use miette::Diagnostic;
use num_bigint::BigUint;
use num_traits::Num;
use thiserror::Error;

use crate::symcc::{bitvec::BitVec, type_abbrevs::TWO_HUNDRED_FIFTY_SIX};

/// The most significant decimal digits a value below 2^256 can have
const MAX_DECIMAL_DIGITS: usize = 78;

/// The most significant hex digits a value below 2^256 can have
const MAX_HEX_DIGITS: usize = 64;

/// Internal representation of Cedar `uint256` values: a natural number below
/// 2^256. The field is private so the bound holds by construction.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uint256(BigUint);

/// Errors in [`Uint256`] operations.
#[derive(Debug, Diagnostic, Error, PartialEq, Eq)]
pub enum Uint256Error {
    /// The string is not decimal digits or `0x` followed by hex digits.
    #[error("unable to parse `{0}` as a uint256")]
    ParseError(String),
    /// The string is a `-` followed by a well-formed (possibly too large) value.
    #[error("`{0}` is negative, but uint256 values are unsigned")]
    Negative(String),
    /// The value is 2^256 or more.
    #[error("`{0}` is out of range for uint256")]
    Overflow(String),
}

impl Uint256 {
    /// The value as a natural number below 2^256.
    pub fn as_nat(&self) -> &BigUint {
        &self.0
    }

    /// The value as a 256-bit bitvector.
    pub fn to_bitvec(&self) -> BitVec {
        BitVec::of_nat(TWO_HUNDRED_FIFTY_SIX, self.0.clone())
    }
}

impl TryFrom<BigUint> for Uint256 {
    type Error = Uint256Error;

    /// Fails for values of 2^256 or more.
    fn try_from(n: BigUint) -> Result<Self, Self::Error> {
        if n.bits() <= u64::from(TWO_HUNDRED_FIFTY_SIX.get()) {
            Ok(Self(n))
        } else {
            Err(Uint256Error::Overflow(n.to_string()))
        }
    }
}

impl FromStr for Uint256 {
    type Err = Uint256Error;

    /// Accepts one or more ASCII decimal digits, or `0x` followed by one or
    /// more ASCII hex digits of either case, with any number of leading zeros.
    ///
    /// The string is checked by hand before `num-bigint` sees it, because
    /// `num-bigint` also accepts `+` and `_` and its conversion cost grows
    /// faster than linearly with the length.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.strip_prefix('-') {
            // A `-` before an otherwise well-formed (possibly too large)
            // value is reported as negative; anything else after a `-`
            // (including another `-`) is malformed
            Some(rest) => Err(match Self::parse_unsigned(rest, s) {
                Ok(_) | Err(Uint256Error::Overflow(_)) => Uint256Error::Negative(s.to_string()),
                Err(_) => Uint256Error::ParseError(s.to_string()),
            }),
            None => Self::parse_unsigned(s, s),
        }
    }
}

impl Uint256 {
    /// Parse `body`, which has no sign, reporting errors against the whole
    /// input `s`.
    fn parse_unsigned(body: &str, s: &str) -> Result<Self, Uint256Error> {
        let (digits, radix, max_digits) = match body.strip_prefix("0x") {
            Some(hex) => (hex, 16, MAX_HEX_DIGITS),
            None => (body, 10, MAX_DECIMAL_DIGITS),
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return Err(Uint256Error::ParseError(s.to_string()));
        }
        let significant = digits.trim_start_matches('0');
        if significant.is_empty() {
            return Ok(Self(BigUint::ZERO));
        }
        if significant.len() > max_digits {
            return Err(Uint256Error::Overflow(s.to_string()));
        }
        let n = BigUint::from_str_radix(significant, radix)
            .map_err(|_| Uint256Error::ParseError(s.to_string()))?;
        Self::try_from(n).map_err(|_| Uint256Error::Overflow(s.to_string()))
    }
}

impl std::fmt::Display for Uint256 {
    /// Formats the value in canonical decimal form.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cedar_policy_core::ast::{PartialValue, Value};
    use cedar_policy_core::extensions::uint256;

    /// 2^256 - 1, the largest uint256 value, in decimal.
    const MAX_DEC: &str =
        "115792089237316195423570985008687907853269984665640564039457584007913129639935";

    #[test]
    fn parse() {
        assert_eq!(Uint256::from_str("0").unwrap().as_nat(), &BigUint::ZERO);
        assert_eq!(
            Uint256::from_str("0x8ac7230489e80000").unwrap(),
            Uint256::from_str("10000000000000000000").unwrap()
        );
        assert_eq!(Uint256::from_str(MAX_DEC).unwrap().to_string(), MAX_DEC);
        let max_hex = format!("0x{}", "F".repeat(64));
        assert_eq!(Uint256::from_str(&max_hex).unwrap().to_string(), MAX_DEC);
        assert_eq!(
            Uint256::from_str(&format!("0x1{}", "0".repeat(64))),
            Err(Uint256Error::Overflow(format!("0x1{}", "0".repeat(64))))
        );
        let below_minus_max = format!("-1{}", "0".repeat(78));
        for s in ["-0", "-1", "-0x1", below_minus_max.as_str()] {
            assert_eq!(
                Uint256::from_str(s),
                Err(Uint256Error::Negative(s.into())),
                "{s}"
            );
        }
        let many_dashes = "-".repeat(100_000);
        // malformed characters win over an out-of-range digit prefix
        let wide_then_junk = format!("1{}x", "0".repeat(78));
        let negative_wide_then_junk = format!("-{wide_then_junk}");
        let hex_wide_then_junk = format!("-0x1{}g", "0".repeat(64));
        for s in [
            "",
            "0x",
            "+1",
            "1_000",
            " 1",
            "0X1",
            "1.0",
            "\u{0663}",
            "-",
            "--1",
            "-abc",
            "-0x",
            "- 1",
            &many_dashes,
            &wide_then_junk,
            &negative_wide_then_junk,
            &hex_wide_then_junk,
        ] {
            assert_eq!(
                Uint256::from_str(s),
                Err(Uint256Error::ParseError(s.into())),
                "{s:?}"
            );
        }
        // leading zeros do not count towards the digit limit
        let padded = format!("{}{MAX_DEC}", "0".repeat(500));
        assert_eq!(Uint256::from_str(&padded).unwrap().to_string(), MAX_DEC);
        assert_eq!(
            Uint256::from_str("1").unwrap().to_bitvec(),
            BitVec::of_u128(TWO_HUNDRED_FIFTY_SIX, 1)
        );
    }

    #[test]
    fn try_from_checks_range() {
        let one = BigUint::from(1u8);
        assert!(Uint256::try_from((&one << 256u32) - 1u8).is_ok());
        assert!(Uint256::try_from(&one << 256u32).is_err());
    }

    /// Evaluate `uint256(s)` with the `cedar-policy-core` extension.
    fn core_parse(s: &str) -> Option<Value> {
        let ext = uint256::extension();
        let name = cedar_policy_core::ast::Name::parse_unqualified_name("uint256").unwrap();
        match ext.get_func(&name).unwrap().call(&[s.into()]) {
            Ok(PartialValue::Value(v)) => Some(v),
            Ok(PartialValue::Residual(_)) => panic!("unexpected residual"),
            Err(_) => None,
        }
    }

    /// Deterministic pseudo-random sequence (SplitMix64)
    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// The symcc parser and the `cedar-policy-core` parser accept the same
    /// strings and agree on the value (compared through Cedar `Value`s, whose
    /// equality is numeric).
    #[test]
    fn agrees_with_cedar_policy_core() {
        let mut corpus: Vec<String> = [
            "0",
            "00",
            "007",
            "1",
            "0x",
            "0x0",
            "0x00",
            "0xA",
            "0xa",
            "0Xa",
            "x1",
            "-",
            "-1",
            "-0",
            "-0x1",
            "+1",
            "",
            " ",
            " 1",
            "1 ",
            "1_0",
            "1.0",
            "1e3",
            "0x0x1",
            "0xg",
            "0b1",
            "\u{0663}",
            "\u{ff11}",
            "0x\u{0661}",
            MAX_DEC,
            "115792089237316195423570985008687907853269984665640564039457584007913129639936",
            "999999999999999999999999999999999999999999999999999999999999999999999999999999",
        ]
        .map(String::from)
        .to_vec();
        corpus.push(format!("0x{}", "f".repeat(64)));
        corpus.push(format!("0x{}", "f".repeat(65)));
        corpus.push(format!("0x{}1", "0".repeat(100)));
        corpus.push(format!("{}1", "0".repeat(100)));
        let mut state = 7;
        let alphabet: Vec<char> = "0123456789abcdefABCDEFxX-+_ .".chars().collect();
        for _ in 0..3000 {
            let len = (splitmix64(&mut state) % 80) as usize;
            let mut s: String = (0..len)
                .map(|_| {
                    let i = usize::try_from(splitmix64(&mut state)).unwrap() % alphabet.len();
                    alphabet[i]
                })
                .collect();
            if splitmix64(&mut state).is_multiple_of(2) {
                s = format!("0x{s}");
            }
            corpus.push(s);
            // well-formed values of random magnitude
            let bits = splitmix64(&mut state) % 260;
            let mut n = BigUint::ZERO;
            for _ in 0..bits.div_ceil(64) {
                n = (n << 64u32) + splitmix64(&mut state);
            }
            n >>= (bits.div_ceil(64) * 64).saturating_sub(bits);
            corpus.push(n.to_string());
            corpus.push(format!("0x{n:x}"));
        }
        for s in &corpus {
            let core = core_parse(s);
            let symcc = Uint256::from_str(s);
            match (&core, &symcc) {
                (Some(v), Ok(u)) => {
                    let canonical = core_parse(&u.to_string()).unwrap();
                    assert_eq!(v, &canonical, "{s:?}");
                }
                (None, Err(_)) => {}
                _ => panic!("parsers disagree on {s:?}: core {core:?}, symcc {symcc:?}"),
            }
        }
    }
}
