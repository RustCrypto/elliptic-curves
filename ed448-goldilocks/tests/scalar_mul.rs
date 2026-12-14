//! Agreement of the scalar multiplication paths with double-and-add over the group law.

#![allow(
    clippy::op_ref,
    reason = "every reference variant of `Mul` is a separate impl"
)]

use ed448_goldilocks::{
    DecafPoint, DecafScalar, EdwardsPoint, EdwardsScalar, MontgomeryPoint,
    elliptic_curve::{
        Group,
        bigint::U448,
        group::Curve,
        ops::{LinearCombination, MulByGeneratorVartime, MulVartime},
        scalar::FromUintUnchecked,
    },
};
use proptest::prelude::*;

const ORDER: U448 = *ed448_goldilocks::ORDER.as_ref();

const EDGE_SCALARS: [U448; 24] = [
    U448::ZERO,
    U448::ONE,
    U448::from_u64(2),
    U448::from_u64(3),
    U448::from_u64(4),
    U448::from_u64(5),
    U448::from_u64(7),
    U448::from_u64(8),
    U448::from_u64(9),
    U448::from_u64(15),
    U448::from_u64(16),
    U448::from_u64(17),
    U448::from_u64(0x88),
    U448::from_u64(0xffff_ffff_ffff_ffff),
    U448::ONE.shl_vartime(224),
    U448::ONE.shl_vartime(444),
    U448::ONE.shl_vartime(445).wrapping_sub(&U448::ONE),
    U448::ONE.shl_vartime(445),
    U448::ONE.shl_vartime(445).wrapping_add(&U448::ONE),
    U448::from_be_hex(
        "0888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888",
    ),
    U448::from_be_hex(
        "0777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777",
    ),
    ORDER.shr_vartime(1),
    ORDER.wrapping_sub(&U448::from_u64(2)),
    ORDER.wrapping_sub(&U448::ONE),
];

fn double_and_add<P: Group>(point: P, scalar: U448) -> P {
    let mut multiple = P::identity();
    for i in (0..448).rev() {
        multiple = multiple.double();
        if scalar.bit_vartime(i) {
            multiple += point;
        }
    }
    multiple
}

fn setup_points<P: Group>() -> [P; 4] {
    let generator = P::generator();
    let multiple = double_and_add(
        generator,
        U448::from_be_hex(
            "1e63e8073b089f0747cf8cac2c3dc2732aae8688a8fa552ba8cb0ae8c0be082e74d657641d9ac30a087b8fb97f8ed27dc96a3c35ffb823a3",
        ),
    );
    [
        generator,
        generator.double(),
        generator.double() + generator,
        multiple,
    ]
}

fn chunk_pattern(kind: u8, random: u64, width: u32) -> u64 {
    let max = u64::MAX >> (64 - width);
    match kind % 8 {
        0 => 0,
        1 => 1,
        2 => max,
        3 => max - 1,
        4 => 1 << (width - 1),
        5 => max >> 1,
        _ => random & max,
    }
}

fn integers() -> impl Strategy<Value = U448> {
    let uniform = any::<[u8; 56]>().prop_map(|bytes| U448::from_le_slice(&bytes));
    let edge = (0..EDGE_SCALARS.len()).prop_map(|i| EDGE_SCALARS[i]);
    let chunks = (
        prop_oneof![Just(4u32), Just(8), Just(32), Just(64)],
        any::<[(u8, u64); 16]>(),
        any::<u64>(),
    )
        .prop_map(|(width, chunks, fill)| {
            let mut integer = U448::ZERO;
            for i in 0..448 / width {
                let (kind, random) = chunks[(i % 16) as usize];
                let random = random ^ fill.rotate_left(i);
                let chunk = U448::from_u64(chunk_pattern(kind, random, width));
                integer |= chunk.shl_vartime(i * width);
            }
            integer
        });
    prop_oneof![uniform, edge, chunks]
}

fn canonical_integers() -> impl Strategy<Value = U448> {
    integers().prop_map(|integer| integer.rem_vartime(ed448_goldilocks::ORDER.as_nz_ref()))
}

fn assert_edwards_paths_agree(point: EdwardsPoint, integer: U448) {
    let scalar = EdwardsScalar::from_uint_unchecked(integer);
    let expected = double_and_add(point, integer);
    let affine = point.to_affine();
    let mut assigned = point;
    assigned *= scalar;

    assert_eq!(point.scalar_mul(&scalar), expected);
    assert_eq!(point * scalar, expected);
    assert_eq!(point * &scalar, expected);
    assert_eq!(&point * scalar, expected);
    assert_eq!(&point * &scalar, expected);
    assert_eq!(assigned, expected);
    assert_eq!(point.mul_vartime(scalar), expected);
    assert_eq!(point.mul_vartime(&scalar), expected);
    assert_eq!((&point).mul_vartime(&scalar), expected);
    assert_eq!(affine * scalar, expected);
    assert_eq!(&affine * &scalar, expected);
    assert_eq!(affine.mul_vartime(scalar), expected);
    assert_eq!((&affine).mul_vartime(&scalar), expected);
    assert_eq!(EdwardsPoint::lincomb(&[(point, scalar)]), expected);
    assert_eq!(EdwardsPoint::lincomb_vartime(&[(point, scalar)]), expected);
}

fn assert_edwards_generator_paths_agree(integer: U448) {
    let scalar = EdwardsScalar::from_uint_unchecked(integer);
    let expected = double_and_add(EdwardsPoint::GENERATOR, integer);

    assert_eq!(EdwardsPoint::mul_by_generator(&scalar), expected);
    assert_eq!(EdwardsPoint::mul_by_generator_vartime(&scalar), expected);
}

fn assert_decaf_paths_agree(point: DecafPoint, integer: U448) {
    let scalar = DecafScalar::from_uint_unchecked(integer);
    let expected = double_and_add(point, integer);
    let affine = point.to_affine();
    let mut assigned = point;
    assigned *= scalar;

    assert_eq!(point * scalar, expected);
    assert_eq!(point * &scalar, expected);
    assert_eq!(&point * scalar, expected);
    assert_eq!(&point * &scalar, expected);
    assert_eq!(assigned, expected);
    assert_eq!(point.mul_vartime(scalar), expected);
    assert_eq!(point.mul_vartime(&scalar), expected);
    assert_eq!((&point).mul_vartime(&scalar), expected);
    assert_eq!(affine * scalar, expected);
    assert_eq!(&affine * &scalar, expected);
    assert_eq!(affine.mul_vartime(scalar), expected);
    assert_eq!((&affine).mul_vartime(&scalar), expected);
    assert_eq!(DecafPoint::lincomb(&[(point, scalar)]), expected);
    assert_eq!(DecafPoint::lincomb_vartime(&[(point, scalar)]), expected);
}

fn assert_decaf_generator_paths_agree(integer: U448) {
    let scalar = DecafScalar::from_uint_unchecked(integer);
    let expected = double_and_add(DecafPoint::GENERATOR, integer);

    assert_eq!(DecafPoint::mul_by_generator(&scalar), expected);
    assert_eq!(DecafPoint::mul_by_generator_vartime(&scalar), expected);
}

fn assert_montgomery_ladder_agrees(point: EdwardsPoint, integer: U448) {
    let scalar = EdwardsScalar::from_uint_unchecked(integer);
    let expected = double_and_add(point, integer).to_montgomery();
    let base = point.to_montgomery();

    assert_eq!(&base * &scalar, expected);
    assert_eq!(&scalar * &base, expected);
}

fn montgomery_edge_scalars() -> impl Iterator<Item = U448> {
    EDGE_SCALARS.into_iter().chain([
        ORDER,
        ORDER.wrapping_add(&U448::ONE),
        U448::MAX,
        U448::MAX.wrapping_sub(&U448::from_u64(3)),
    ])
}

#[test]
fn edwards_paths_agree_on_edge_scalars() {
    for point in setup_points::<EdwardsPoint>() {
        for integer in EDGE_SCALARS {
            assert_edwards_paths_agree(point, integer);
        }
    }
    for integer in EDGE_SCALARS {
        assert_edwards_generator_paths_agree(integer);
    }
}

#[test]
fn decaf_paths_agree_on_edge_scalars() {
    for point in setup_points::<DecafPoint>() {
        for integer in EDGE_SCALARS {
            assert_decaf_paths_agree(point, integer);
        }
    }
    for integer in EDGE_SCALARS {
        assert_decaf_generator_paths_agree(integer);
    }
}

#[test]
fn montgomery_ladder_agrees_with_double_and_add_on_even_edge_scalars() {
    assert_eq!(
        EdwardsPoint::GENERATOR.to_montgomery(),
        MontgomeryPoint::GENERATOR
    );
    for point in setup_points::<EdwardsPoint>() {
        for integer in montgomery_edge_scalars().filter(|integer| !integer.bit_vartime(0)) {
            assert_montgomery_ladder_agrees(point, integer);
        }
    }
}

#[test]
#[ignore = "fixed by #1996"]
fn montgomery_ladder_agrees_with_double_and_add_on_odd_edge_scalars() {
    for point in setup_points::<EdwardsPoint>() {
        for integer in montgomery_edge_scalars().filter(|integer| integer.bit_vartime(0)) {
            assert_montgomery_ladder_agrees(point, integer);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn edwards_paths_agree(i in 0usize..4, integer in canonical_integers()) {
        assert_edwards_paths_agree(setup_points::<EdwardsPoint>()[i], integer);
        assert_edwards_generator_paths_agree(integer);
    }

    #[test]
    fn decaf_paths_agree(i in 0usize..4, integer in canonical_integers()) {
        assert_decaf_paths_agree(setup_points::<DecafPoint>()[i], integer);
        assert_decaf_generator_paths_agree(integer);
    }

    #[test]
    fn montgomery_ladder_agrees_with_double_and_add(i in 0usize..4, integer in integers()) {
        prop_assume!(!integer.bit_vartime(0), "fixed by #1996");
        assert_montgomery_ladder_agrees(setup_points::<EdwardsPoint>()[i], integer);
    }

    #[test]
    fn edwards_linear_combination_agrees(
        a in canonical_integers(),
        b in canonical_integers(),
    ) {
        let [_, _, p, q] = setup_points::<EdwardsPoint>();
        let (k, l) = (
            EdwardsScalar::from_uint_unchecked(a),
            EdwardsScalar::from_uint_unchecked(b),
        );
        let expected = double_and_add(p, a) + double_and_add(q, b);
        let generator_expected = double_and_add(EdwardsPoint::GENERATOR, a) + double_and_add(q, b);

        prop_assert_eq!(EdwardsPoint::lincomb(&[(p, k), (q, l)]), expected);
        prop_assert_eq!(EdwardsPoint::lincomb_vartime(&[(p, k), (q, l)]), expected);
        prop_assert_eq!(
            EdwardsPoint::mul_by_generator_and_mul_add_vartime(&k, &l, &q),
            generator_expected
        );
    }

    #[test]
    fn decaf_linear_combination_agrees(
        a in canonical_integers(),
        b in canonical_integers(),
    ) {
        let [_, _, p, q] = setup_points::<DecafPoint>();
        let (k, l) = (
            DecafScalar::from_uint_unchecked(a),
            DecafScalar::from_uint_unchecked(b),
        );
        let expected = double_and_add(p, a) + double_and_add(q, b);
        let generator_expected = double_and_add(DecafPoint::GENERATOR, a) + double_and_add(q, b);

        prop_assert_eq!(DecafPoint::lincomb(&[(p, k), (q, l)]), expected);
        prop_assert_eq!(DecafPoint::lincomb_vartime(&[(p, k), (q, l)]), expected);
        prop_assert_eq!(
            DecafPoint::mul_by_generator_and_mul_add_vartime(&k, &l, &q),
            generator_expected
        );
    }
}
