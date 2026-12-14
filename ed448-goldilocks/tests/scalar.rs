//! Scalar arithmetic tests against plain integer arithmetic modulo the group order.

use ed448_goldilocks::{
    Decaf448, DecafScalar, DecafScalarBytes, EdwardsScalar, EdwardsScalarBytes,
    elliptic_curve::{
        Field, PrimeField, SecretKey,
        bigint::{U512, U1024},
    },
};
use proptest::prelude::*;

const L: U512 = U512::from_be_hex(
    "00000000000000003fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
);

const POWERS_OF_TWO: [u32; 6] = [64, 224, 445, 446, 447, 448];

fn sub_order_once(x: U512) -> U512 {
    if x >= L { x.wrapping_sub(&L) } else { x }
}

fn add_mod_l(a: U512, b: U512) -> U512 {
    sub_order_once(a.wrapping_add(&b))
}

fn sub_mod_l(a: U512, b: U512) -> U512 {
    sub_order_once(a.wrapping_add(&L).wrapping_sub(&b))
}

fn mul_mod_l(a: U512, b: U512) -> U512 {
    let mut product = U512::ZERO;
    for i in (0..448).rev() {
        product = add_mod_l(product, product);
        if b.bit_vartime(i) {
            product = add_mod_l(product, a);
        }
    }
    product
}

fn halve_mod_l(a: U512) -> U512 {
    if a.bit_vartime(0) {
        a.wrapping_add(&L).shr_vartime(1)
    } else {
        a.shr_vartime(1)
    }
}

fn integer_mod_l(le_bytes: &[u8]) -> U512 {
    let mut integer = U512::ZERO;
    for byte in le_bytes.iter().rev() {
        for i in (0..8).rev() {
            integer = add_mod_l(integer, integer);
            if byte >> i & 1 == 1 {
                integer = add_mod_l(integer, U512::ONE);
            }
        }
    }
    integer
}

fn is_below_order(le_bytes: &[u8; 56]) -> bool {
    let mut padded = [0; 64];
    padded[..56].copy_from_slice(le_bytes);
    U512::from_le_slice(&padded) < L
}

fn to_le_bytes<const N: usize>(integer: U1024) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&integer.to_le_bytes()[..N]);
    bytes
}

fn add_offset(integer: U1024, offset: i8) -> U1024 {
    let distance = U1024::from_u8(offset.unsigned_abs());
    if offset < 0 {
        integer.wrapping_sub(&distance)
    } else {
        integer.wrapping_add(&distance)
    }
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

fn chunks() -> impl Strategy<Value = U1024> {
    (
        prop_oneof![Just(28u32), Just(32), Just(56), Just(64)],
        any::<[(u8, u64); 16]>(),
        prop_oneof![Just(0u32), Just(2), Just(3)],
    )
        .prop_map(|(width, chunks, shift)| {
            let mut integer = U1024::ZERO;
            for (i, (kind, random)) in (0u32..).zip(chunks) {
                if i * width < 448 {
                    let chunk = U1024::from_u64(chunk_pattern(kind, random, width));
                    integer |= chunk.shl_vartime(i * width);
                }
            }
            integer.shr_vartime(shift)
        })
}

fn narrow_bytes() -> impl Strategy<Value = [u8; 56]> {
    let uniform = any::<[u8; 56]>();
    let near_multiple = (0u8..=4, -2i8..=2).prop_map(|(multiple, offset)| {
        let integer = L
            .resize::<{ U1024::LIMBS }>()
            .wrapping_mul(&U1024::from_u8(multiple));
        to_le_bytes(add_offset(integer, offset))
    });
    let near_power = (0..POWERS_OF_TWO.len(), -2i8..=2).prop_map(|(i, offset)| {
        let integer = U1024::ONE.shl_vartime(POWERS_OF_TWO[i]);
        to_le_bytes(add_offset(integer, offset))
    });
    prop_oneof![
        uniform,
        near_multiple,
        near_power,
        chunks().prop_map(to_le_bytes)
    ]
}

fn wide_bytes<const N: usize>() -> impl Strategy<Value = [u8; N]> {
    let uniform = any::<[u8; N]>();
    let narrow = narrow_bytes().prop_map(|low| {
        let mut bytes = [0; N];
        bytes[..56].copy_from_slice(&low);
        bytes
    });
    let ones = (0..=N, 0..=N).prop_map(|(from, to)| {
        let mut bytes = [0; N];
        for byte in bytes.iter_mut().take(to).skip(from) {
            *byte = 0xff;
        }
        bytes
    });
    let quotient = prop_oneof![
        chunks(),
        (chunks(), any::<u16>())
            .prop_map(|(low, high)| low | U1024::from_u16(high).shl_vartime(448)),
    ];
    let near_multiple = (quotient, -2i8..=2).prop_map(|(quotient, offset)| {
        let integer = L.resize::<{ U1024::LIMBS }>().wrapping_mul(&quotient);
        to_le_bytes(add_offset(integer, offset))
    });
    prop_oneof![uniform, narrow, ones, near_multiple]
}

fn canonical_integers() -> impl Strategy<Value = U512> {
    narrow_bytes().prop_map(|bytes| integer_mod_l(&bytes))
}

macro_rules! scalar_tests {
    ($module:ident, $scalar:ty, $repr:literal, $wide:literal) => {
        mod $module {
            use super::*;

            fn to_scalar(integer: U512) -> $scalar {
                let mut bytes = [0; $repr];
                bytes[..56].copy_from_slice(&integer.to_le_bytes()[..56]);
                <$scalar>::from_canonical_bytes(&bytes.into()).unwrap()
            }

            fn to_integer(scalar: $scalar) -> U512 {
                let bytes = scalar.to_bytes();
                assert!(is_below_order(&bytes));
                integer_mod_l(&bytes)
            }

            #[test]
            fn range_ends_reduce_to_integer_remainder() {
                let order_minus_one = L.wrapping_sub(&U512::ONE);
                let cases = [
                    (L.wrapping_sub(&U512::ONE), order_minus_one),
                    (L, U512::ZERO),
                    (L.wrapping_add(&U512::ONE), U512::ONE),
                    (L.shl_vartime(1), U512::ZERO),
                    (L.shl_vartime(2).wrapping_sub(&U512::ONE), order_minus_one),
                    (L.shl_vartime(2), U512::ZERO),
                ];
                for (input, expected) in cases {
                    let mut bytes = [0; $repr];
                    bytes[..56].copy_from_slice(&input.to_le_bytes()[..56]);
                    let reduced = <$scalar>::from_bytes_mod_order(&bytes.into());
                    assert_eq!(to_integer(reduced), expected);
                }

                let mut bytes = [0; $repr];
                bytes[..56].copy_from_slice(&[0xff; 56]);
                let reduced = <$scalar>::from_bytes_mod_order(&bytes.into());
                assert_eq!(to_integer(reduced), integer_mod_l(&[0xff; 56]));

                let mut two_pow_446 = [0; $repr];
                two_pow_446[55] = 0x40;
                let reduced = <$scalar>::from_bytes_mod_order(&two_pow_446.into());
                assert_eq!(to_integer(reduced), integer_mod_l(&two_pow_446));

                let reduced = <$scalar>::from_bytes_mod_order_wide(&[0xff; $wide].into());
                assert_eq!(to_integer(reduced), integer_mod_l(&[0xff; $wide]));
            }

            proptest! {
                #[test]
                fn add_matches_integer_arithmetic(a in canonical_integers(), b in canonical_integers()) {
                    let sum = to_scalar(a) + to_scalar(b);
                    prop_assert_eq!(to_integer(sum), add_mod_l(a, b));
                }

                #[test]
                fn sub_matches_integer_arithmetic(a in canonical_integers(), b in canonical_integers()) {
                    let difference = to_scalar(a) - to_scalar(b);
                    prop_assert_eq!(to_integer(difference), sub_mod_l(a, b));
                }

                #[test]
                fn mul_matches_integer_arithmetic(a in canonical_integers(), b in canonical_integers()) {
                    let product = to_scalar(a) * to_scalar(b);
                    prop_assert_eq!(to_integer(product), mul_mod_l(a, b));
                }

                #[test]
                fn square_matches_integer_arithmetic(a in canonical_integers()) {
                    prop_assert_eq!(to_integer(to_scalar(a).square()), mul_mod_l(a, a));
                }

                #[test]
                fn neg_matches_integer_arithmetic(a in canonical_integers()) {
                    prop_assert_eq!(to_integer(-to_scalar(a)), sub_mod_l(U512::ZERO, a));
                }

                #[test]
                fn double_matches_integer_arithmetic(a in canonical_integers()) {
                    prop_assert_eq!(to_integer(to_scalar(a).double()), add_mod_l(a, a));
                }

                #[test]
                fn div_by_2_matches_integer_arithmetic(a in canonical_integers()) {
                    prop_assert_eq!(to_integer(to_scalar(a).div_by_2()), halve_mod_l(a));
                }

                #[test]
                fn invert_matches_integer_arithmetic(a in canonical_integers()) {
                    let inverse = to_scalar(a).invert();
                    let checked = Option::<$scalar>::from(Field::invert(&to_scalar(a)));

                    if a == U512::ZERO {
                        prop_assert_eq!(to_integer(inverse), U512::ZERO);
                        prop_assert_eq!(checked, None);
                    } else {
                        prop_assert_eq!(mul_mod_l(a, to_integer(inverse)), U512::ONE);
                        prop_assert_eq!(checked, Some(inverse));
                    }
                }

                #[test]
                fn sqrt_matches_integer_arithmetic(a in canonical_integers()) {
                    let square = mul_mod_l(a, a);
                    let non_square = sub_mod_l(U512::ZERO, square);

                    let root = to_integer(to_scalar(square).sqrt().unwrap());
                    prop_assert!(root == a || root == sub_mod_l(U512::ZERO, a));
                    prop_assert_eq!(
                        bool::from(to_scalar(non_square).sqrt().is_some()),
                        a == U512::ZERO
                    );
                }

                #[test]
                fn from_bytes_mod_order_matches_integer_reduction(low in narrow_bytes()) {
                    let mut bytes = [0; $repr];
                    bytes[..56].copy_from_slice(&low);
                    let reduced = <$scalar>::from_bytes_mod_order(&bytes.into());
                    prop_assert_eq!(to_integer(reduced), integer_mod_l(&low));
                }

                #[test]
                fn from_bytes_mod_order_wide_matches_integer_reduction(
                    bytes in wide_bytes::<$wide>()
                ) {
                    let reduced = <$scalar>::from_bytes_mod_order_wide(&bytes.into());
                    prop_assert_eq!(to_integer(reduced), integer_mod_l(&bytes));
                }

                #[test]
                fn canonical_bytes_round_trip(a in canonical_integers()) {
                    let repr: [u8; $repr] = to_scalar(a).to_repr().into();
                    prop_assert_eq!(&repr[..56], &a.to_le_bytes()[..56]);
                    prop_assert!(repr[56..].iter().all(|&byte| byte == 0));
                }
            }
        }
    };
}

scalar_tests!(edwards, EdwardsScalar, 57, 114);
scalar_tests!(decaf, DecafScalar, 56, 112);

proptest! {
    #[test]
    fn decaf_from_canonical_bytes_accepts_only_integers_below_order(bytes in narrow_bytes()) {
        let decoded = DecafScalar::from_canonical_bytes(&bytes.into());
        prop_assert_eq!(bool::from(decoded.is_some()), is_below_order(&bytes));
    }

    #[test]
    fn edwards_from_canonical_bytes_accepts_only_integers_below_order(
        low in narrow_bytes(),
        high in prop_oneof![Just(0u8), any::<u8>()],
    ) {
        prop_assume!(high == 0 || !is_below_order(&low), "fixed by #1949");
        let mut bytes = [0; 57];
        bytes[..56].copy_from_slice(&low);
        bytes[56] = high;
        let decoded = EdwardsScalar::from_canonical_bytes(&bytes.into());
        prop_assert_eq!(bool::from(decoded.is_some()), high == 0 && is_below_order(&low));
    }
}

#[test]
#[ignore = "fixed by #1949"]
fn edwards_from_canonical_bytes_refuses_nonzero_last_byte() {
    let order_minus_one: [u8; 56] =
        to_le_bytes(L.resize::<{ U1024::LIMBS }>().wrapping_sub(&U1024::ONE));
    for (low, high) in [([0; 56], 1), ([0; 56], 0x80), (order_minus_one, 0xff)] {
        let mut bytes = EdwardsScalarBytes::default();
        bytes[..56].copy_from_slice(&low);
        bytes[56] = high;
        assert!(bool::from(
            EdwardsScalar::from_canonical_bytes(&bytes).is_none()
        ));
    }
}

#[test]
#[ignore = "fixed by #1939"]
fn decaf_secret_key_round_trips() {
    let scalar = DecafScalar::from(0x0102_0304_0506_0708u64);
    let repr: DecafScalarBytes = scalar.to_repr();
    let decoded = SecretKey::<Decaf448>::from_bytes(&repr)
        .ok()
        .map(|secret_key| *secret_key.to_nonzero_scalar().as_ref());
    assert_eq!(decoded, Some(scalar));
}
