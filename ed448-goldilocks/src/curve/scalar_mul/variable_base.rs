#![allow(non_snake_case)]

use super::window::wnaf::LookupTable;
use crate::EdwardsScalar;
use crate::curve::twedwards::{extended::ExtendedPoint, extensible::ExtensiblePoint};
use subtle::{Choice, ConditionallyNegatable};

pub fn variable_base(point: &ExtendedPoint, s: &EdwardsScalar) -> ExtensiblePoint {
    let mut result = ExtensiblePoint::IDENTITY;

    // Recode Scalar
    let scalar = s.to_radix_16();

    let lookup = LookupTable::from(point);

    for i in (0..113).rev() {
        result = result.double().double().double().double();

        // The mask is the top bit, will be 1 for negative numbers, 0 for positive numbers
        let mask = scalar[i] >> 7;
        let sign = mask & 0x1;
        // Use the mask to get the absolute value of scalar
        let abs_value = ((scalar[i] + mask) ^ mask).cast_unsigned();

        let mut neg_P = lookup.select(u32::from(abs_value));
        neg_P.conditional_negate(Choice::from(sign.cast_unsigned()));

        result = result.to_extended().add_projective_niels(&neg_P);
    }

    result
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::TWISTED_EDWARDS_BASE_POINT;
    use crate::curve::scalar_mul::double_and_add;
    use elliptic_curve::bigint::U448;
    use proptest::{prop_assert_eq, property_test};

    const EDGE_SCALARS: [U448; 12] = [
        U448::ZERO,
        U448::ONE,
        U448::from_u64(7),
        U448::from_u64(8),
        U448::from_u64(9),
        U448::from_u64(0x88),
        U448::from_be_hex(
            "0888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888",
        ),
        U448::from_be_hex(
            "8888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888",
        ),
        U448::from_be_hex(
            "7777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777",
        ),
        crate::ORDER.as_ref().wrapping_sub(&U448::ONE),
        *crate::ORDER.as_ref(),
        U448::MAX,
    ];

    #[test]
    fn test_scalar_mul() {
        // XXX: In the future use known multiples from Sage in bytes form?
        let twisted_point = TWISTED_EDWARDS_BASE_POINT;
        let scalar = EdwardsScalar::new(U448::from_be_hex(
            "05ca185aee2e1b73def437f63c003777083f83043fe5bf1aab454c66b64629d1de8026c1307f665ead0b70151533427ce128ae786ee372b7",
        ));

        let got = variable_base(&twisted_point, &scalar);

        let got2 = double_and_add(&twisted_point, scalar.bits());
        assert_eq!(got, got2);

        // Lets see if this is conserved over the isogenies
        let edwards_point = twisted_point.to_untwisted();
        let got_untwisted_point = edwards_point.scalar_mul(&scalar);
        let expected_untwisted_point = got.to_extended().to_untwisted();
        assert_eq!(got_untwisted_point, expected_untwisted_point);
    }

    #[test]
    fn test_simple_scalar_mul_identities() {
        let x = TWISTED_EDWARDS_BASE_POINT;

        // Test that 1 * P = P
        let exp = variable_base(&x, &EdwardsScalar::from(1u8));
        assert!(x == exp);
        // Test that 2 * (P + P) = 4 * P
        let expected_two_x = x.add_extended(&x).double();
        let got = variable_base(&x, &EdwardsScalar::from(4u8));
        assert!(expected_two_x == got);
    }

    #[test]
    fn variable_base_matches_double_and_add_on_edge_scalars() {
        let point = TWISTED_EDWARDS_BASE_POINT;
        for integer in EDGE_SCALARS {
            let scalar = EdwardsScalar::new(integer);
            assert_eq!(
                variable_base(&point, &scalar),
                double_and_add(&point, scalar.bits())
            );
        }
    }

    #[property_test]
    fn variable_base_matches_double_and_add(bytes: [u8; 56], is_doubled: bool) {
        let mut point = TWISTED_EDWARDS_BASE_POINT;
        if is_doubled {
            point = point.to_extensible().double().to_extended();
        }
        let scalar = EdwardsScalar::new(U448::from_le_slice(&bytes));
        prop_assert_eq!(
            variable_base(&point, &scalar),
            double_and_add(&point, scalar.bits())
        );
    }
}
