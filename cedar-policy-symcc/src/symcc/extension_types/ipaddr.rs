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

//! This module defines Cedar IpAddr values and functions.
//! It is based on
//! <https://github.com/cedar-policy/cedar-spec/blob/main/cedar-lean/Cedar/Spec/Ext/IPAddr.lean>

// ----- IPv4Addr and IPv6Addr -----

use std::{str::FromStr, sync::LazyLock};

use miette::Diagnostic;
use thiserror::Error;

use crate::{
    symcc::{
        bitvec::{BitVec, BitVecError},
        type_abbrevs::{nat, Nat, Width, EIGHT, FIVE, SEVEN, TWO},
    },
    type_abbrevs::SIXTEEN,
};

/// Errors in [`IPNet`] operations.
#[derive(Debug, Diagnostic, Error)]
pub enum IPError {
    /// Errors in [`BitVec`] operations.
    #[error("bit-vector error when manipulating ip addresses")]
    BitVecError(#[from] BitVecError),
    /// Expected octets when constructing IP addresses.
    #[error("expected octets when constructing IP addresses")]
    ExepectedOctet,
    /// Parse error.
    #[error("unable to parse `{0}` as an IPv4 or IPv6 address")]
    ParseError(String),
}

type Result<T> = std::result::Result<T, IPError>;

// ----- IPNetPrefix, CIDR, and IPNet -----

pub(crate) const V4_WIDTH: Width = FIVE;
pub(crate) const V6_WIDTH: Width = SEVEN;

/// Panics if `2^w` exceeds `u32::MAX`, i.e., if `w` exceeds 32. Currently, callers do not use `w` exceeding 7.
const fn addr_size(w: u32) -> Width {
    #[expect(
        clippy::expect_used,
        reason = "Function is documented to panic if 2^w exceeds u32::MAX"
    )]
    // if `w` is itself a constant, this `expect()` is evaluated at compile-time because of the `const fn`
    TWO.checked_pow(w).expect("width should not overflow u32")
}

const V4_SIZE: Width = addr_size(V4_WIDTH.get());
const V6_SIZE: Width = addr_size(V6_WIDTH.get());

/// Internal representation of IPv4 addresses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPv4Addr {
    /// The 32-bit value of the IPv4 address.
    /// Invariant: Width must be equal to V4_SIZE
    val: BitVec,
}

impl IPv4Addr {
    fn mk(a0: &BitVec, a1: &BitVec, a2: &BitVec, a3: &BitVec) -> Result<Self> {
        if a0.width() == EIGHT && a1.width() == EIGHT && a2.width() == EIGHT && a3.width() == EIGHT
        {
            let val = BitVec::concat(a0, &BitVec::concat(a1, &BitVec::concat(a2, a3)?)?)?;
            Ok(Self { val })
        } else {
            Err(IPError::ExepectedOctet)
        }
    }

    /// Helper method that does not exist in the corresponding Lean code
    fn mk_u8(a0: u8, a1: u8, a2: u8, a3: u8) -> Self {
        #[expect(
            clippy::unwrap_used,
            reason = "Cannot panic because bitwidth is guaranteed to be 8."
        )]
        Self::mk(
            &BitVec::of_u128(EIGHT, u128::from(a0)),
            &BitVec::of_u128(EIGHT, u128::from(a1)),
            &BitVec::of_u128(EIGHT, u128::from(a2)),
            &BitVec::of_u128(EIGHT, u128::from(a3)),
        )
        .unwrap()
    }

    /// Constructs an `IPv4Addr` from a bit vector. Returns `None` if the bit
    /// vector width is not `V4_SIZE`.
    pub fn try_from_bitvec(val: BitVec) -> Option<Self> {
        (val.width() == V4_SIZE).then_some(Self { val })
    }

    /// Get this `IPv4Addr` as a bit vector
    pub fn as_bitvec(&self) -> &BitVec {
        &self.val
    }

    /// Get this `IPv4Addr` as a bit vector
    pub fn into_bitvec(self) -> BitVec {
        self.val
    }
}

/// Internal representation of IPv6 addresses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]

pub struct IPv6Addr {
    /// The 128-bit value of the IPv6 address.
    /// Invariant: Width must be equal to V6_SIZE
    val: BitVec,
}

impl IPv6Addr {
    #[expect(clippy::too_many_arguments, reason = "IPv6 has this many components")]
    fn mk(
        a0: &BitVec,
        a1: &BitVec,
        a2: &BitVec,
        a3: &BitVec,
        a4: &BitVec,
        a5: &BitVec,
        a6: &BitVec,
        a7: &BitVec,
    ) -> Result<Self> {
        if a0.width() == SIXTEEN
            && a1.width() == SIXTEEN
            && a2.width() == SIXTEEN
            && a3.width() == SIXTEEN
            && a4.width() == SIXTEEN
            && a5.width() == SIXTEEN
            && a6.width() == SIXTEEN
            && a7.width() == SIXTEEN
        {
            let val = BitVec::concat(
                a0,
                &BitVec::concat(
                    a1,
                    &BitVec::concat(
                        a2,
                        &BitVec::concat(
                            a3,
                            &BitVec::concat(a4, &BitVec::concat(a5, &BitVec::concat(a6, a7)?)?)?,
                        )?,
                    )?,
                )?,
            )?;
            Ok(Self { val })
        } else {
            Err(IPError::ExepectedOctet)
        }
    }

    /// Helper method that does not exist in the corresponding Lean code
    #[expect(clippy::too_many_arguments, reason = "IPv6 has this many components")]
    fn mk_u16(a0: u16, a1: u16, a2: u16, a3: u16, a4: u16, a5: u16, a6: u16, a7: u16) -> Self {
        #[expect(
            clippy::unwrap_used,
            reason = "Cannot panic because bitwidth is guaranteed to be 16."
        )]
        Self::mk(
            &BitVec::of_u128(SIXTEEN, u128::from(a0)),
            &BitVec::of_u128(SIXTEEN, u128::from(a1)),
            &BitVec::of_u128(SIXTEEN, u128::from(a2)),
            &BitVec::of_u128(SIXTEEN, u128::from(a3)),
            &BitVec::of_u128(SIXTEEN, u128::from(a4)),
            &BitVec::of_u128(SIXTEEN, u128::from(a5)),
            &BitVec::of_u128(SIXTEEN, u128::from(a6)),
            &BitVec::of_u128(SIXTEEN, u128::from(a7)),
        )
        .unwrap()
    }

    /// Constructs an `IPv6Addr` from a bit vector. Returns `None` if the bit
    /// vector width is not `V6_SIZE`.
    pub fn try_from_bitvec(val: BitVec) -> Option<Self> {
        (val.width() == V6_SIZE).then_some(Self { val })
    }

    /// Get this `IPv6Addr` as a bit vector
    pub fn as_bitvec(&self) -> &BitVec {
        &self.val
    }

    /// Get this `IPv6Addr` as a bit vector
    pub fn into_bitvec(self) -> BitVec {
        self.val
    }
}

/// Internal representation of IPv4 prefixes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IPv4Prefix {
    /// Optional IPv4 prefix value.
    /// INVARIANT: width must be equal to V4_WIDTH
    val: Option<BitVec>,
}

impl PartialOrd for IPv4Prefix {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for IPv4Prefix {
    // Uses `to_nat` to match Lean's `IPNetPrefix.lt`.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        IPv4Prefix::to_nat(self).cmp(&IPv4Prefix::to_nat(other))
    }
}

impl IPv4Prefix {
    fn of_nat(pre: Nat) -> Self {
        if pre < nat(V4_SIZE.get()) {
            Self {
                val: Some(BitVec::of_nat(V4_WIDTH, pre)),
            }
        } else {
            Self { val: None }
        }
    }

    fn to_nat(pre: &Self) -> Nat {
        match &pre.val {
            Some(bv) => bv.to_nat(),
            None => nat(V4_SIZE.get()),
        }
    }

    /// Constructs an `IPv4Prefix` from a bit vector. Returns `None` if the bit
    /// vector is present but the width is not `V4_WIDTH`.
    pub fn try_from_bitvec(val: Option<BitVec>) -> Option<Self> {
        val.as_ref()
            .is_none_or(|bv| bv.width() == V4_WIDTH)
            .then_some(Self { val })
    }

    /// Get this `IPv4Prefix` as a bit vector
    pub fn as_bitvec(&self) -> Option<&BitVec> {
        self.val.as_ref()
    }

    /// Get this `IPv4Prefix` as a bit vector
    pub fn into_bitvec(self) -> Option<BitVec> {
        self.val
    }
}

/// Internal representation of IPv6 prefixes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IPv6Prefix {
    /// Optional IPv6 prefix value.
    /// INVARIANT: width must be equal to V6_WIDTH
    val: Option<BitVec>,
}

impl PartialOrd for IPv6Prefix {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for IPv6Prefix {
    // Uses `to_nat` to match Lean's `IPNetPrefix.lt`.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        IPv6Prefix::to_nat(self).cmp(&IPv6Prefix::to_nat(other))
    }
}

impl IPv6Prefix {
    fn of_nat(pre: Nat) -> Self {
        if pre < nat(V6_SIZE.get()) {
            Self {
                val: Some(BitVec::of_nat(V6_WIDTH, pre)),
            }
        } else {
            Self { val: None }
        }
    }

    fn to_nat(pre: &Self) -> Nat {
        match &pre.val {
            Some(bv) => bv.to_nat(),
            None => nat(V6_SIZE.get()),
        }
    }

    /// Constructs an `IPv6Prefix` from a bit vector. Returns `None` if the
    /// bit-vector is present but its width is not `V6_WIDTH`.
    pub fn try_from_bitvec(val: Option<BitVec>) -> Option<Self> {
        val.as_ref()
            .is_none_or(|bv| bv.width() == V6_WIDTH)
            .then_some(Self { val })
    }

    /// Get this `IPv6Prefix` as a bit vector
    pub fn as_bitvec(&self) -> Option<&BitVec> {
        self.val.as_ref()
    }

    /// Get this `IPv6Prefix` as a bit vector
    pub fn into_bitvec(self) -> Option<BitVec> {
        self.val
    }
}

/// Internal representation of a single IPv4 address,
/// or a range of IPv4 addresses defined by a CIDR suffix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CIDRv4 {
    /// Address
    pub addr: IPv4Addr,
    /// Prefix
    pub prefix: IPv4Prefix,
}

impl CIDRv4 {
    const SIZE: Width = V4_SIZE;

    fn subnet_width(&self) -> BitVec {
        match &self.prefix.val {
            Some(bv) => {
                let n: BitVec = BitVec::of_nat(Self::SIZE, nat(Self::SIZE.get()));
                let prefix_zero_extend = BitVec::zero_extend(bv, Self::SIZE);
                #[expect(
                    clippy::unwrap_used,
                    reason = "Both of the operands have width `Self::SIZE`"
                )]
                BitVec::sub(&n, &prefix_zero_extend).unwrap()
            }
            None => BitVec::of_u128(Self::SIZE, 0),
        }
    }

    fn range(&self) -> (IPv4Addr, IPv4Addr) {
        let width = self.subnet_width();
        #[expect(
            clippy::unwrap_used,
            reason = "Shifts cannot panic because subnet_width is guaranteed to fit in u32."
        )]
        let lo = BitVec::shl(&BitVec::lshr(&self.addr.val, &width).unwrap(), &width).unwrap();
        let one = BitVec::of_u128(Self::SIZE, 1);
        #[expect(
            clippy::unwrap_used,
            reason = "Shifts cannot panic because subnet_width is guaranteed to fit in u32. Add and sub cannot panic because the bit-vectors have the same width."
        )]
        let hi = BitVec::sub(
            &BitVec::add(&lo, &BitVec::shl(&one, &width).unwrap()).unwrap(),
            &one,
        )
        .unwrap();
        (IPv4Addr { val: lo }, IPv4Addr { val: hi })
    }

    #[expect(
        clippy::unwrap_used,
        reason = "Ule cannot panic because range returns bit-vectors of width Self::SIZE which are the same bitwidth."
    )]
    fn in_range(&self, other: &CIDRv4) -> bool {
        let (lo, hi) = self.range();
        let (other_lo, other_hi) = other.range();

        BitVec::ule(&hi.val, &other_hi.val).unwrap() && BitVec::ule(&other_lo.val, &lo.val).unwrap()
    }
}

/// Internal representation of a single IPv6 address,
/// or a range of IPv6 addresses defined by a CIDR suffix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CIDRv6 {
    /// Address
    pub addr: IPv6Addr,
    /// Prefix
    pub prefix: IPv6Prefix,
}

impl CIDRv6 {
    const SIZE: Width = V6_SIZE;

    fn subnet_width(&self) -> BitVec {
        match &self.prefix.val {
            Some(bv) => {
                let n: BitVec = BitVec::of_nat(Self::SIZE, nat(Self::SIZE.get()));
                let prefix_zero_extend = BitVec::zero_extend(bv, Self::SIZE);
                #[expect(
                    clippy::unwrap_used,
                    reason = "Both of the operands have width `Self::SIZE`"
                )]
                BitVec::sub(&n, &prefix_zero_extend).unwrap()
            }
            None => BitVec::of_u128(Self::SIZE, 0),
        }
    }

    fn range(&self) -> (IPv6Addr, IPv6Addr) {
        let width = self.subnet_width();
        #[expect(
            clippy::unwrap_used,
            reason = "Shifts cannot panic because subnet_width is guaranteed to fit in u32."
        )]
        let lo = BitVec::shl(&BitVec::lshr(&self.addr.val, &width).unwrap(), &width).unwrap();
        let one = BitVec::of_u128(Self::SIZE, 1);
        #[expect(
            clippy::unwrap_used,
            reason = "Shifts cannot panic because subnet_width is guaranteed to fit in u32. Add and sub cannot panic because the bit-vectors have the same width."
        )]
        let hi = BitVec::sub(
            &BitVec::add(&lo, &BitVec::shl(&one, &width).unwrap()).unwrap(),
            &one,
        )
        .unwrap();
        (IPv6Addr { val: lo }, IPv6Addr { val: hi })
    }

    #[expect(
        clippy::unwrap_used,
        reason = "Ule cannot panic because range returns bit-vectors of width Self::SIZE which are the same bitwidth."
    )]
    fn in_range(&self, other: &CIDRv6) -> bool {
        let (lo, hi) = self.range();
        let (other_lo, other_hi) = other.range();
        BitVec::ule(&hi.val, &other_hi.val).unwrap() && BitVec::ule(&other_lo.val, &lo.val).unwrap()
    }
}

/// Internal representation of a Cedar `ipaddr` value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IPNet {
    /// An IPv4 address.
    V4(CIDRv4),
    /// An IPv6 address.
    V6(CIDRv6),
}

static LOOP_BACK_ADDRESS_V4: LazyLock<IPv4Addr> = LazyLock::new(|| IPv4Addr::mk_u8(127, 0, 0, 0));
static LOOP_BACK_ADDRESS_V6: LazyLock<IPv6Addr> =
    LazyLock::new(|| IPv6Addr::mk_u16(0, 0, 0, 0, 0, 0, 0, 1));
pub(crate) static LOOP_BACK_CIDR_V4: LazyLock<IPNet> = LazyLock::new(|| {
    IPNet::V4(CIDRv4 {
        addr: (*LOOP_BACK_ADDRESS_V4).clone(),
        prefix: IPv4Prefix::of_nat(nat(8)),
    })
});
pub(crate) static LOOP_BACK_CIDR_V6: LazyLock<IPNet> = LazyLock::new(|| {
    IPNet::V6(CIDRv6 {
        addr: (*LOOP_BACK_ADDRESS_V6).clone(),
        prefix: IPv6Prefix::of_nat(nat(128)),
    })
});

static MULTICAST_ADDRESS_V4: LazyLock<IPv4Addr> =
    LazyLock::new(|| IPv4Addr::mk_u8(0b11100000, 0, 0, 0));
static MULTICAST_ADDRESS_V6: LazyLock<IPv6Addr> =
    LazyLock::new(|| IPv6Addr::mk_u16(0xff00, 0, 0, 0, 0, 0, 0, 0));
pub(crate) static MULTICAST_CIDR_V4: LazyLock<IPNet> = LazyLock::new(|| {
    IPNet::V4(CIDRv4 {
        addr: (*MULTICAST_ADDRESS_V4).clone(),
        prefix: IPv4Prefix::of_nat(nat(4)),
    })
});
pub(crate) static MULTICAST_CIDR_V6: LazyLock<IPNet> = LazyLock::new(|| {
    IPNet::V6(CIDRv6 {
        addr: (*MULTICAST_ADDRESS_V6).clone(),
        prefix: IPv6Prefix::of_nat(nat(8)),
    })
});

impl IPNet {
    /// Checks if the [`IPNet`] is an IPv4 address.
    pub fn is_v4(&self) -> bool {
        matches!(self, IPNet::V4 { .. })
    }

    /// Checks if the [`IPNet`] is an IPv6 address.
    pub fn is_v6(&self) -> bool {
        matches!(self, IPNet::V6 { .. })
    }

    /// Checks if the [`IPNet`] is in the range of another [`IPNet`].
    pub fn in_range(&self, other: &IPNet) -> bool {
        match (self, other) {
            (IPNet::V4(v4), IPNet::V4(other_v4)) => v4.in_range(other_v4),
            (IPNet::V6(v6), IPNet::V6(other_v6)) => v6.in_range(other_v6),
            _ => false,
        }
    }

    /// Checks if the [`IPNet`] is a loopback address.
    pub fn is_loopback(&self) -> bool {
        self.in_range(match self {
            IPNet::V4(_) => &LOOP_BACK_CIDR_V4,
            IPNet::V6(_) => &LOOP_BACK_CIDR_V6,
        })
    }

    /// Checks if the [`IPNet`] is a multicast address.
    pub fn is_multicast(&self) -> bool {
        self.in_range(match self {
            IPNet::V4(_) => &MULTICAST_CIDR_V4,
            IPNet::V6(_) => &MULTICAST_CIDR_V6,
        })
    }
}

impl FromStr for IPNet {
    type Err = IPError;

    fn from_str(s: &str) -> Result<Self> {
        let (addr, prefix) = cedar_policy_core::extensions::ipaddr::parse_ipaddr(s)
            .map_err(|_| IPError::ParseError(s.to_string()))?;
        Ok(match addr {
            std::net::IpAddr::V4(v4) => {
                let [a0, a1, a2, a3] = v4.octets();
                IPNet::V4(CIDRv4 {
                    addr: IPv4Addr::mk_u8(a0, a1, a2, a3),
                    prefix: IPv4Prefix::of_nat(nat(u32::from(prefix))),
                })
            }
            std::net::IpAddr::V6(v6) => {
                let [a0, a1, a2, a3, a4, a5, a6, a7] = v6.segments();
                IPNet::V6(CIDRv6 {
                    addr: IPv6Addr::mk_u16(a0, a1, a2, a3, a4, a5, a6, a7),
                    prefix: IPv6Prefix::of_nat(nat(u32::from(prefix))),
                })
            }
        })
    }
}

impl Default for IPNet {
    fn default() -> Self {
        IPNet::V4(CIDRv4 {
            addr: IPv4Addr::mk_u8(0, 0, 0, 0),
            prefix: IPv4Prefix { val: None },
        })
    }
}

impl std::fmt::Display for IPNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IPNet::V4(CIDRv4 { addr, prefix }) => {
                let v = addr.val.to_nat();
                let a0 = (v.clone() >> 24) & nat(0xFF);
                let a1 = (v.clone() >> 16) & nat(0xFF);
                let a2 = (v.clone() >> 8) & nat(0xFF);
                let a3 = v & nat(0xFF);
                write!(
                    f,
                    "{}.{}.{}.{}/{}",
                    a0,
                    a1,
                    a2,
                    a3,
                    IPv4Prefix::to_nat(prefix)
                )
            }
            IPNet::V6(CIDRv6 { addr, prefix }) => {
                let v = addr.val.to_nat();
                let a0 = (v.clone() >> 112) & nat(0xFFFF);
                let a1 = (v.clone() >> 96) & nat(0xFFFF);
                let a2 = (v.clone() >> 80) & nat(0xFFFF);
                let a3 = (v.clone() >> 64) & nat(0xFFFF);
                let a4 = (v.clone() >> 48) & nat(0xFFFF);
                let a5 = (v.clone() >> 32) & nat(0xFFFF);
                let a6 = (v.clone() >> 16) & nat(0xFFFF);
                let a7 = v & nat(0xFFFF);
                write!(
                    f,
                    "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}/{}",
                    a0,
                    a1,
                    a2,
                    a3,
                    a4,
                    a5,
                    a6,
                    a7,
                    IPv6Prefix::to_nat(prefix)
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::symcc::type_abbrevs::*;

    fn test_valid(str: &str, expected: &IPNet) {
        assert_eq!(&IPNet::from_str(str).unwrap(), expected);
    }

    fn test_invalid(str: &str, _msg: &str) {
        IPNet::from_str(str).unwrap_err();
    }

    fn ipv4(a0: u8, a1: u8, a2: u8, a3: u8, pre: Width) -> IPNet {
        IPNet::V4(CIDRv4 {
            addr: IPv4Addr::mk_u8(a0, a1, a2, a3),
            prefix: IPv4Prefix::of_nat(pre.get().into()),
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "IPv6 addresses simply have this many components"
    )]
    fn ipv6(
        a0: u16,
        a1: u16,
        a2: u16,
        a3: u16,
        a4: u16,
        a5: u16,
        a6: u16,
        a7: u16,
        pre: Width,
    ) -> IPNet {
        IPNet::V6(CIDRv6 {
            addr: IPv6Addr::mk_u16(a0, a1, a2, a3, a4, a5, a6, a7),
            prefix: IPv6Prefix::of_nat(pre.get().into()),
        })
    }

    #[test]
    fn tests_for_valid_strings() {
        test_valid("127.0.0.1", &ipv4(127, 0, 0, 1, V4_SIZE));
        test_valid("127.3.4.1/2", &ipv4(127, 3, 4, 1, TWO));
        test_valid("::", &ipv6(0, 0, 0, 0, 0, 0, 0, 0, V6_SIZE));
        test_valid("::/5", &ipv6(0, 0, 0, 0, 0, 0, 0, 0, FIVE));
        test_valid("a::", &ipv6(0xa, 0, 0, 0, 0, 0, 0, 0, V6_SIZE));
        test_valid("::f", &ipv6(0, 0, 0, 0, 0, 0, 0, 0xf, V6_SIZE));
        test_valid(
            "F:AE::F:5:F:F:0",
            &ipv6(0xf, 0xae, 0, 0xf, 0x5, 0xf, 0xf, 0, V6_SIZE),
        );
        test_valid(
            "a::f/120",
            &ipv6(0xa, 0, 0, 0, 0, 0, 0, 0xf, HUNDRED_TWENTY),
        );
    }

    #[test]
    fn tests_for_invalid_strings() {
        test_invalid("127.0.0.1.", "trailing dot");
        test_invalid(".127.0.0.1", "leading dot");
        test_invalid("127.0..0.1", "double dot");
        test_invalid("256.0.0.1", "group out of range");
        test_invalid("127.0.a.1", "no hex in IPv4");
        test_invalid("127.3.4.1/33", "prefix out of range");
        test_invalid("::::", "too many double colons");
        test_invalid("::f::", "too many double colons");
        test_invalid("F:AE::F:5:F:F:0:0", "too many groups");
        test_invalid("F:A:F:5:F:F:0:0:1", "too many groups");
        test_invalid("F:A", "too few groups");
        test_invalid("::ffff1", "group out of range");
        test_invalid("F:AE::F:5:F:F:0/129", "prefix out of range");
        test_invalid("::ffff:127.0.0.1", "no IPv4 embedded in IPv6");
        test_invalid("::/00", "no leading zeros");
        test_invalid("::/01", "no leading zeros");
        test_invalid("::/001", "no leading zeros");
        test_invalid("127.0.0.1/01", "no leading zeros");
        test_invalid("F:AE::F:5:F:F:0/01", "no leading zeros");
        test_invalid("+1.0.0.1", "no leading plus in octet");
        test_invalid("127.0.0.1/+8", "no leading plus in IPv4 prefix");
        test_invalid("::/+8", "no leading plus in IPv6 prefix");
        test_invalid("1_0.0.0.1", "no underscore in octet");
        test_invalid("127.0.0.1/1_6", "no underscore in IPv4 prefix");
        test_invalid("::/1_6", "no underscore in IPv6 prefix");
    }

    fn parse_unwrap(s: &str) -> IPNet {
        IPNet::from_str(s).unwrap()
    }

    #[test]
    fn tests_for_is_loopback() {
        assert!(parse_unwrap("127.0.0.1").is_loopback());
        assert!(!parse_unwrap("::B").is_loopback());
        assert!(parse_unwrap("::1").is_loopback());
        assert!(!parse_unwrap("::ffff:ff00:0001").is_loopback());
    }

    #[test]
    fn tests_for_in_range() {
        assert!(parse_unwrap("238.238.238.238").in_range(&parse_unwrap("238.238.238.41/12")));
        assert!(parse_unwrap("238.238.238.238").in_range(&parse_unwrap("238.238.238.238")));
        assert!(parse_unwrap("F:AE::F:5:F:F:0").in_range(&parse_unwrap("F:AE::F:5:F:F:0")));
        assert!(parse_unwrap("F:AE::F:5:F:F:1").in_range(&parse_unwrap("F:AE::F:5:F:F:0/127")));
        assert!(!parse_unwrap("F:AE::F:5:F:F:2").in_range(&parse_unwrap("F:AE::F:5:F:F:0/127")));
        assert!(!parse_unwrap("0.0.0.0").in_range(&parse_unwrap("::")));
        assert!(!parse_unwrap("::").in_range(&parse_unwrap("0.0.0.0")));
        assert!(parse_unwrap("10.0.0.0").in_range(&parse_unwrap("10.0.0.0/24")));
        assert!(parse_unwrap("10.0.0.0").in_range(&parse_unwrap("10.0.0.0/32")));
        assert!(parse_unwrap("10.0.0.0").in_range(&parse_unwrap("10.0.0.1/24")));
        assert!(!parse_unwrap("10.0.0.0").in_range(&parse_unwrap("10.0.0.1/32")));
        assert!(parse_unwrap("10.0.0.1").in_range(&parse_unwrap("10.0.0.0/24")));
        assert!(parse_unwrap("10.0.0.1").in_range(&parse_unwrap("10.0.0.1/24")));
        assert!(!parse_unwrap("10.0.0.0/24").in_range(&parse_unwrap("10.0.0.0/32")));
        assert!(parse_unwrap("10.0.0.0/32").in_range(&parse_unwrap("10.0.0.0/24")));
        assert!(parse_unwrap("10.0.0.1/24").in_range(&parse_unwrap("10.0.0.0/24")));
        assert!(parse_unwrap("10.0.0.1/24").in_range(&parse_unwrap("10.0.0.1/24")));
        assert!(parse_unwrap("10.0.0.0/24").in_range(&parse_unwrap("10.0.0.1/24")));
        assert!(!parse_unwrap("10.0.0.0/24").in_range(&parse_unwrap("10.0.0.0/29")));
        assert!(parse_unwrap("10.0.0.0/29").in_range(&parse_unwrap("10.0.0.0/24")));
        assert!(!parse_unwrap("10.0.0.0/24").in_range(&parse_unwrap("10.0.0.1/29")));
        assert!(parse_unwrap("10.0.0.0/29").in_range(&parse_unwrap("10.0.0.1/24")));
        assert!(!parse_unwrap("10.0.0.1/24").in_range(&parse_unwrap("10.0.0.0/29")));
        assert!(parse_unwrap("10.0.0.1/29").in_range(&parse_unwrap("10.0.0.0/24")));
        assert!(parse_unwrap("10.0.0.0/32").in_range(&parse_unwrap("10.0.0.0/32")));
        assert!(parse_unwrap("10.0.0.0/32").in_range(&parse_unwrap("10.0.0.0")));
        assert!(parse_unwrap("0.0.0.0/31").in_range(&parse_unwrap("0.0.0.1/31")));
        assert!(parse_unwrap("0.0.0.1/31").in_range(&parse_unwrap("0.0.0.0/31")));
    }

    #[test]
    fn tests_for_ipnet_equality() {
        assert_eq!(
            IPNet::from_str("10.0.0.0").unwrap(),
            IPNet::from_str("10.0.0.0").unwrap()
        );
        assert_ne!(
            IPNet::from_str("10.0.0.0").unwrap(),
            IPNet::from_str("10.0.0.1").unwrap()
        );
        assert_eq!(
            IPNet::from_str("10.0.0.0/32").unwrap(),
            IPNet::from_str("10.0.0.0").unwrap()
        );
        assert_ne!(
            IPNet::from_str("10.0.0.0/24").unwrap(),
            IPNet::from_str("10.0.0.0").unwrap()
        );
        assert_eq!(
            IPNet::from_str("10.0.0.0/24").unwrap(),
            IPNet::from_str("10.0.0.0/24").unwrap()
        );
        assert_ne!(
            IPNet::from_str("10.0.0.0/24").unwrap(),
            IPNet::from_str("10.0.0.0/29").unwrap()
        );
    }

    #[test]
    fn tests_for_string_formatting() {
        // Test cases from Lean code
        assert_eq!(parse_unwrap("192.168.0.1/32").to_string(), "192.168.0.1/32");
        assert_eq!(parse_unwrap("0.0.0.0/1").to_string(), "0.0.0.0/1");
        assert_eq!(parse_unwrap("8.8.8.8/24").to_string(), "8.8.8.8/24");
        assert_eq!(
            parse_unwrap("1:2:3:4:a:b:c:d/128").to_string(),
            "0001:0002:0003:0004:000a:000b:000c:000d/128"
        );
        assert_eq!(
            parse_unwrap("1:22:333:4444:a:bb:ccc:dddd/128").to_string(),
            "0001:0022:0333:4444:000a:00bb:0ccc:dddd/128"
        );
        assert_eq!(
            parse_unwrap("7:70:700:7000::a00/128").to_string(),
            "0007:0070:0700:7000:0000:0000:0000:0a00/128"
        );
        assert_eq!(
            parse_unwrap("::ffff/128").to_string(),
            "0000:0000:0000:0000:0000:0000:0000:ffff/128"
        );
        assert_eq!(
            parse_unwrap("ffff::/4").to_string(),
            "ffff:0000:0000:0000:0000:0000:0000:0000/4"
        );
    }

    #[test]
    fn multicast() {
        assert!(parse_unwrap("ff02::1").is_multicast());
        assert!(!parse_unwrap("ffff:bb00::2:2a:6065/5").is_multicast());
        assert!(parse_unwrap("224.0.0.0").is_multicast());
        assert!(!parse_unwrap("240.0.0.0/16").is_multicast());
    }

    fn extract_v4(s: &str) -> CIDRv4 {
        match IPNet::from_str(s).unwrap() {
            IPNet::V4(c) => c,
            _ => panic!("expected V4"),
        }
    }

    fn extract_v6(s: &str) -> CIDRv6 {
        match IPNet::from_str(s).unwrap() {
            IPNet::V6(c) => c,
            _ => panic!("expected V6"),
        }
    }

    #[test]
    fn tests_for_ipv4prefix_partial_ord() {
        use std::cmp::Ordering;
        let prefix_0 = extract_v4("10.0.0.0/0").prefix;
        let prefix_8 = extract_v4("10.0.0.0/8").prefix;
        let prefix_24 = extract_v4("10.0.0.0/24").prefix;
        let prefix_none = extract_v4("10.0.0.0").prefix;

        assert_eq!(prefix_0.partial_cmp(&prefix_8), Some(Ordering::Less));
        assert_eq!(prefix_8.partial_cmp(&prefix_24), Some(Ordering::Less));
        assert_eq!(prefix_24.partial_cmp(&prefix_none), Some(Ordering::Less));
        assert_eq!(prefix_8.partial_cmp(&prefix_8), Some(Ordering::Equal));
        assert_eq!(prefix_none.partial_cmp(&prefix_0), Some(Ordering::Greater));
        assert!(prefix_0 < prefix_8);
        assert!(prefix_none > prefix_24);
    }

    #[test]
    fn tests_for_ipv6prefix_partial_ord() {
        use std::cmp::Ordering;
        let prefix_0 = extract_v6("::/0").prefix;
        let prefix_8 = extract_v6("::/8").prefix;
        let prefix_64 = extract_v6("::/64").prefix;
        let prefix_none = extract_v6("::").prefix;

        assert_eq!(prefix_0.partial_cmp(&prefix_8), Some(Ordering::Less));
        assert_eq!(prefix_8.partial_cmp(&prefix_64), Some(Ordering::Less));
        assert_eq!(prefix_64.partial_cmp(&prefix_none), Some(Ordering::Less));
        assert_eq!(prefix_8.partial_cmp(&prefix_8), Some(Ordering::Equal));
        assert_eq!(prefix_none.partial_cmp(&prefix_0), Some(Ordering::Greater));
        assert!(prefix_0 < prefix_8);
        assert!(prefix_none > prefix_64);
    }

    #[test]
    fn ipnet_address_with_prefix_before_prefixless() {
        // Two V4 addresses with the same addr but one has no prefix and the other has a prefix.
        let addr_no_prefix = IPNet::from_str("2.2.2.2").unwrap(); // prefix = None
        let addr_prefix_2 = IPNet::from_str("2.2.2.2/2").unwrap(); // prefix = Some(2)
        assert!(
            addr_prefix_2 < addr_no_prefix,
            "address with prefix/2 should sort before prefix-less address"
        );

        // Same check for IPv6.
        let v6_no_prefix = IPNet::from_str("::1").unwrap(); // prefix = None
        let v6_prefix_30 = IPNet::from_str("::1/30").unwrap(); // prefix = Some(30)
        assert!(
            v6_prefix_30 < v6_no_prefix,
            "IPv6 address with /30 should sort before prefix-less address"
        );
    }
}
