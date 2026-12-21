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

//! Contains tests for typechecking Cedar extensions

use crate::ast::Expr;
use crate::validator::{diagnostics::ValidationError, types::Type};
use std::str::FromStr;

use super::test_utils::{
    assert_exactly_one_diagnostic, assert_typecheck_fails_empty_schema,
    assert_typechecks_empty_schema, expr_id_placeholder, get_loc,
};

#[test]
#[cfg(feature = "ipaddr")]
fn ip_extension_typechecks() {
    use crate::ast::Name;

    let ipaddr_name = Name::parse_unqualified_name("ipaddr").expect("should be a valid identifier");
    let expr = Expr::from_str("ip(\"127.0.0.1\")").expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(ipaddr_name));
    let expr = Expr::from_str("ip(\"1:2:3:4::/48\").isIpv4()").expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str("ip(\"127.0.0.1\").isInRange(ip(\"1:2:3:4::/48\"))")
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
}

#[test]
#[cfg(feature = "ipaddr")]
fn ip_extension_typecheck_fails() {
    use crate::ast::Name;

    use crate::validator::typecheck::test::test_utils::assert_exactly_one_diagnostic;

    let ipaddr_name = Name::parse_unqualified_name("ipaddr").expect("should be a valid identifier");
    let src = "ip(3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::extension(ipaddr_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "3"),
            expr_id_placeholder(),
            Type::primitive_string(),
            Type::primitive_long(),
            None,
        )
    );
    let src = "ip(\"foo\")";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::extension(ipaddr_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::function_argument_validation(
            get_loc(src, src),
            expr_id_placeholder(),
            "failed to parse as IP address: `\"foo\"`".into(),
            Some(
                "valid IP strings are IPv4/IPv6 addresses or CIDR ranges like `127.0.0.1`, `127.0.0.1/24`, or `ffee::/64`".into(),
            ),
        )
    );
    let src = "ip(\"127.0.0.1\").isIpv4(3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::primitive_boolean());
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::wrong_number_args(get_loc(src, src), expr_id_placeholder(), 1, 2,)
    );
    let src = "ip(\"127.0.0.1\").isInRange(3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::primitive_boolean());
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "3"),
            expr_id_placeholder(),
            Type::extension(ipaddr_name.clone()),
            Type::primitive_long(),
            None,
        )
    );
}

#[test]
fn ip_extension_variadic() {
    use crate::ast::Name;
    let ipaddr_name = Name::parse_unqualified_name("ipaddr").expect("should be a valid identifier");

    let src = "ip(\"192.168.0.1\").isInRange(ip(\"192.168.0.1/24\"), 3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::primitive_boolean());
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "3"),
            expr_id_placeholder(),
            Type::extension(ipaddr_name),
            Type::primitive_long(),
            None,
        )
    );

    let expr = Expr::from_str( "ip(\"127.0.0.1\").isInRange(ip(\"192.168.0.1/24\"), ip(\"192.167.0.1/24\"), ip(\"192.167.0.3/24\"))").expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
}

#[test]
#[cfg(feature = "decimal")]
fn decimal_extension_typechecks() {
    use crate::ast::Name;

    let decimal_name =
        Name::parse_unqualified_name("decimal").expect("should be a valid identifier");
    let expr = Expr::from_str("decimal(\"1.23\")").expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(decimal_name));
    let expr = Expr::from_str("decimal(\"1.23\").lessThan(decimal(\"1.24\"))")
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str("decimal(\"1.23\").lessThanOrEqual(decimal(\"1.24\"))")
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str("decimal(\"1.23\").greaterThan(decimal(\"1.24\"))")
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str("decimal(\"1.23\").greaterThanOrEqual(decimal(\"1.24\"))")
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
}

#[test]
#[cfg(feature = "decimal")]
fn decimal_extension_typecheck_fails() {
    use crate::ast::Name;

    let decimal_name =
        Name::parse_unqualified_name("decimal").expect("should be a valid identifier");
    let src = "decimal(3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::extension(decimal_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "3"),
            expr_id_placeholder(),
            Type::primitive_string(),
            Type::primitive_long(),
            None,
        )
    );
    let src = "decimal(\"foo\")";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::extension(decimal_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::function_argument_validation(
            get_loc(src, src),
            expr_id_placeholder(),
            "failed to parse as a decimal value: `\"foo\"`".into(),
            Some(
                "valid decimal strings look like `12.34`: digits are required on both sides of `.`, up to 4 fractional digits are allowed, and the value must be in range -922337203685477.5808 to 922337203685477.5807".into(),
            ),
        )
    );
    let src = "decimal(\"1.23\").lessThan(3, 4)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::primitive_boolean());
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::wrong_number_args(get_loc(src, src), expr_id_placeholder(), 2, 3,)
    );
    let src = "decimal(\"1.23\").lessThan(4)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::primitive_boolean());
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "4"),
            expr_id_placeholder(),
            Type::extension(decimal_name),
            Type::primitive_long(),
            None,
        )
    );
}

#[test]
#[cfg(feature = "datetime")]
fn datetime_extension_typechecks() {
    use crate::ast::Name;

    let datetime_name =
        Name::parse_unqualified_name("datetime").expect("should be a valid identifier");
    let duration_name =
        Name::parse_unqualified_name("duration").expect("should be a valid identifier");

    let expr = Expr::from_str("datetime(\"2024-10-28\")").expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(datetime_name.clone()));
    let expr = Expr::from_str(r#"datetime("2024-10-28").offset(duration("1d"))"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(datetime_name.clone()));
    let expr = Expr::from_str(r#"datetime("2024-10-28").durationSince(datetime("2024-10-28"))"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(duration_name.clone()));
    let expr =
        Expr::from_str(r#"datetime("2024-10-28").toDate()"#).expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(datetime_name));
    let expr =
        Expr::from_str(r#"datetime("2024-10-28").toTime()"#).expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(duration_name.clone()));
    let expr = Expr::from_str(r#"datetime("2024-10-28") < datetime("2024-10-28")"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str(r#"datetime("2024-10-28") <= datetime("2024-10-28")"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str(r#"datetime("2024-10-28") > datetime("2024-10-28")"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str(r#"datetime("2024-10-28") >= datetime("2024-10-28")"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str(r#"datetime("2024-10-28") == datetime("2024-10-28")"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    let expr = Expr::from_str(r#"datetime("2024-10-28") != datetime("2024-10-28")"#)
        .expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());

    let expr = Expr::from_str("duration(\"1h\")").expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::extension(duration_name));
    let expr =
        Expr::from_str(r#"duration("1h").toMilliseconds()"#).expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_long());
    let expr = Expr::from_str(r#"duration("1h").toSeconds()"#).expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_long());
    let expr = Expr::from_str(r#"duration("1h").toMinutes()"#).expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_long());
    let expr = Expr::from_str(r#"duration("1h").toHours()"#).expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_long());
    let expr = Expr::from_str(r#"duration("1h").toDays()"#).expect("parsing should succeed");
    assert_typechecks_empty_schema(&expr, &Type::primitive_long());
}

#[test]
#[cfg(feature = "datetime")]
fn datetime_extension_typecheck_fails() {
    use crate::ast::Name;

    let datetime_name =
        Name::parse_unqualified_name("datetime").expect("should be a valid identifier");
    let duration_name =
        Name::parse_unqualified_name("duration").expect("should be a valid identifier");

    let src = "datetime(3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors =
        assert_typecheck_fails_empty_schema(&expr, &Type::extension(datetime_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "3"),
            expr_id_placeholder(),
            Type::primitive_string(),
            Type::primitive_long(),
            None,
        )
    );
    let src = "datetime(\"foo\")";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors =
        assert_typecheck_fails_empty_schema(&expr, &Type::extension(datetime_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::function_argument_validation(
            get_loc(src, src),
            expr_id_placeholder(),
            "failed to parse as a datetime value: `\"foo\"`".into(),
            Some(
                "valid datetime strings start with `YYYY-MM-DD` and may optionally include `THH:MM:SS` plus `Z`, `.SSSZ`, or an offset like `+0700`".into(),
            ),
        )
    );

    let src = "duration(3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors =
        assert_typecheck_fails_empty_schema(&expr, &Type::extension(duration_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "3"),
            expr_id_placeholder(),
            Type::primitive_string(),
            Type::primitive_long(),
            None,
        )
    );
    let src = "duration(\"foo\")";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors =
        assert_typecheck_fails_empty_schema(&expr, &Type::extension(duration_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::function_argument_validation(
            get_loc(src, src),
            expr_id_placeholder(),
            "failed to parse as a duration value: `\"foo\"`".into(),
            Some(
                "valid duration strings are concatenated quantity-unit pairs with an optional leading `-`, for example `1d2h3m4s50ms`".into(),
            ),
        )
    );

    // "2024-13-01" matches the date pattern but has an invalid month (13),
    // triggering DateTimeParseError::InvalidDate which has no help text.
    // This exercises the fallback to VALID_DATETIME_HELP.
    let src = r#"datetime("2024-13-01")"#;
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors =
        assert_typecheck_fails_empty_schema(&expr, &Type::extension(datetime_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::function_argument_validation(
            get_loc(src, src),
            expr_id_placeholder(),
            "failed to parse as a datetime value: `\"2024-13-01\"`".into(),
            Some(
                "valid datetime strings start with `YYYY-MM-DD` and may optionally include `THH:MM:SS` plus `Z`, `.SSSZ`, or an offset like `+0700`".into(),
            ),
        )
    );

    let src = r#"datetime("2024-10-28").offset(3, 4)"#;
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors =
        assert_typecheck_fails_empty_schema(&expr, &Type::extension(datetime_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::wrong_number_args(get_loc(src, src), expr_id_placeholder(), 2, 3,)
    );
    let src = r#"datetime("2024-10-28").offset(9)"#;
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors =
        assert_typecheck_fails_empty_schema(&expr, &Type::extension(datetime_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "9"),
            expr_id_placeholder(),
            Type::extension(duration_name.clone()),
            Type::primitive_long(),
            None,
        )
    );

    let src = r#"datetime("2024-10-29") < duration("1h")"#;
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::primitive_boolean());
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, r#"duration("1h")"#),
            expr_id_placeholder(),
            Type::extension(datetime_name),
            Type::extension(duration_name),
            None,
        )
    );
}

#[test]
#[cfg(feature = "uint256")]
fn uint256_extension_typechecks() {
    use crate::ast::Name;

    let uint256_name =
        Name::parse_unqualified_name("uint256").expect("should be a valid identifier");
    for src in [
        r#"uint256("0")"#,
        r#"uint256("0x8ac7230489e80000")"#,
        r#"uint256("115792089237316195423570985008687907853269984665640564039457584007913129639935")"#,
    ] {
        let expr = Expr::from_str(src).expect("parsing should succeed");
        assert_typechecks_empty_schema(&expr, &Type::extension(uint256_name.clone()));
    }
    for op in ["<", "<=", ">", ">=", "==", "!="] {
        let src = format!(r#"uint256("1") {op} uint256("0x2")"#);
        let expr = Expr::from_str(&src).expect("parsing should succeed");
        assert_typechecks_empty_schema(&expr, &Type::primitive_boolean());
    }
}

#[test]
#[cfg(feature = "uint256")]
fn uint256_extension_typecheck_fails() {
    use crate::ast::Name;

    let uint256_name =
        Name::parse_unqualified_name("uint256").expect("should be a valid identifier");

    let src = "uint256(3)";
    let expr = Expr::from_str(src).expect("parsing should succeed");
    let errors = assert_typecheck_fails_empty_schema(&expr, &Type::extension(uint256_name.clone()));
    let type_error = assert_exactly_one_diagnostic(errors);
    assert_eq!(
        type_error,
        ValidationError::expected_type(
            get_loc(src, "3"),
            expr_id_placeholder(),
            Type::primitive_string(),
            Type::primitive_long(),
            None,
        )
    );

    // malformed, negative and out-of-range literals are rejected with a help
    // message specific to the problem
    let out_of_range =
        "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    for (arg, help) in [
        ("1.0", "a uint256 string is decimal digits like `1000`, or `0x` followed by hex digits like `0x3e8`"),
        ("0X10", "a uint256 string is decimal digits like `1000`, or `0x` followed by hex digits like `0x3e8`"),
        ("-1", "uint256 values are unsigned; the value must be in range 0 to 2^256-1"),
        (out_of_range, "the value must be in range 0 to 2^256-1"),
    ] {
        let src = format!(r#"uint256("{arg}")"#);
        let expr = Expr::from_str(&src).expect("parsing should succeed");
        let errors =
            assert_typecheck_fails_empty_schema(&expr, &Type::extension(uint256_name.clone()));
        let type_error = assert_exactly_one_diagnostic(errors);
        assert_eq!(
            type_error,
            ValidationError::function_argument_validation(
                get_loc(&src, &src),
                expr_id_placeholder(),
                format!("failed to parse as a uint256 value: `\"{arg}\"`"),
                Some(help.into()),
            ),
            "{src}"
        );
    }

    // no comparison or arithmetic against `Long`
    // (`if` without a least upper bound is covered with a schema in
    // `cedar-policy/tests/uint256.rs`; here a literal guard would type only
    // the branch it selects)
    for (src, ty) in [
        (r#"uint256("1") < 1"#, Type::primitive_boolean()),
        (r#"1 <= uint256("1")"#, Type::primitive_boolean()),
        (r#"uint256("1") == 1"#, Type::primitive_boolean()),
        (r#"uint256("1") + 1"#, Type::primitive_long()),
        (r#"uint256("1") - uint256("1")"#, Type::primitive_long()),
    ] {
        let expr = Expr::from_str(src).expect("parsing should succeed");
        let errors = assert_typecheck_fails_empty_schema(&expr, &ty);
        assert!(!errors.is_empty(), "{src}");
    }
}
