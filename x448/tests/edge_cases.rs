//! X448 edge cases of RFC 7748 sections 5 and 6.2.

use ed448_goldilocks::{
    EdwardsPoint, EdwardsScalar, EdwardsScalarBytes, elliptic_curve::bigint::U448,
};
use x448::{PublicKey, X448_BASEPOINT_BYTES, x448, x448_unchecked};

const SCALARS: [[u8; 56]; 4] = [
    [0x00; 56], // Clamps to the smallest scalar, 2^447.
    [0xff; 56], // Clamps to the largest scalar, 2^448 - 4.
    [0x42; 56], // Arbitrary.
    [0xa5; 56], // Arbitrary.
];

fn field_modulus() -> U448 {
    U448::MAX.wrapping_sub(&U448::ONE.shl_vartime(224))
}

fn le_bytes(value: U448) -> [u8; 56] {
    let mut bytes = [0; 56];
    bytes.copy_from_slice(&value.to_le_bytes()[..56]);
    bytes
}

fn low_order_points() -> [U448; 3] {
    [
        U448::ZERO,
        U448::ONE,
        field_modulus().wrapping_sub(&U448::ONE),
    ]
}

fn non_canonical_low_order_points() -> [U448; 2] {
    [field_modulus(), field_modulus().wrapping_add(&U448::ONE)]
}

fn multiply_on_edwards(scalar: [u8; 56], point: EdwardsPoint) -> [u8; 56] {
    let mut clamped = EdwardsScalarBytes::default();
    clamped[..56].copy_from_slice(&scalar);
    clamped[0] &= 252;
    clamped[55] |= 128;
    let scalar = EdwardsScalar::from_bytes_mod_order(&clamped);
    (point * scalar).to_montgomery().0
}

#[test]
fn base_point_is_edwards_generator() {
    assert_eq!(
        EdwardsPoint::GENERATOR.to_montgomery().0,
        X448_BASEPOINT_BYTES
    );
}

#[test]
fn clamps_scalar() {
    for scalar in SCALARS {
        let expected = x448(scalar, X448_BASEPOINT_BYTES).unwrap();
        for low_bits in 0..4 {
            for top_bit in [0x00, 0x80] {
                let mut unclamped = scalar;
                unclamped[0] = (unclamped[0] & 0xfc) | low_bits;
                unclamped[55] = (unclamped[55] & 0x7f) | top_bit;
                assert_eq!(x448(unclamped, X448_BASEPOINT_BYTES), Some(expected));
            }
        }
    }
}

#[test]
fn matches_edwards_multiplication() {
    for multiple in 1..=4u8 {
        let point = EdwardsPoint::GENERATOR * EdwardsScalar::from(multiple);
        let u = point.to_montgomery().0;
        for scalar in SCALARS {
            assert_eq!(
                x448(scalar, u),
                Some(multiply_on_edwards(scalar, point)),
                "[{multiple}]B"
            );
        }
    }
}

#[test]
fn reduces_non_canonical_u() {
    let top_end = U448::MAX.wrapping_sub(&field_modulus());
    for scalar in SCALARS {
        for u in [
            U448::from_u8(2),
            U448::from_u8(3),
            U448::from_u8(4),
            top_end,
        ] {
            let canonical = x448_unchecked(scalar, le_bytes(u));
            let non_canonical = le_bytes(u.wrapping_add(&field_modulus()));
            assert_eq!(x448_unchecked(scalar, non_canonical), canonical, "u = {u}");
            assert_eq!(x448(scalar, non_canonical), Some(canonical), "u = {u}");
        }
    }
}

#[test]
fn low_order_point_gives_zero() {
    let points = low_order_points()
        .into_iter()
        .chain(non_canonical_low_order_points());
    for u in points {
        for scalar in SCALARS {
            assert_eq!(x448_unchecked(scalar, le_bytes(u)), [0; 56], "u = {u}");
        }
    }
}

#[test]
fn refuses_low_order_point() {
    for u in low_order_points() {
        assert_eq!(x448(SCALARS[0], le_bytes(u)), None, "u = {u}");
        assert!(PublicKey::from_bytes(&le_bytes(u)).is_none(), "u = {u}");
    }
}

#[test]
#[ignore = "fixed by #1947"]
fn refuses_non_canonical_low_order_point() {
    for u in non_canonical_low_order_points() {
        assert_eq!(x448(SCALARS[0], le_bytes(u)), None, "u = {u}");
        assert!(PublicKey::from_bytes(&le_bytes(u)).is_none(), "u = {u}");
    }
}
