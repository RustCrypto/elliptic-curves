use core::fmt::{self, Debug, Display, Formatter, LowerHex, UpperHex};
use core::iter::{Product, Sum};
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use super::{ConstMontyType, MODULUS};
use crate::{
    AffinePoint, Decaf448, DecafPoint, Ed448, EdwardsPoint,
    curve::twedwards::extended::ExtendedPoint as TwistedExtendedPoint,
};
use elliptic_curve::{
    Field,
    array::Array,
    bigint::{
        NonZero, U448, U704, Zero,
        consts::{U28, U56, U84, U88},
        modular::ConstMontyParams,
    },
    ops::{BatchInvert, Reduce},
    zeroize::DefaultIsZeroes,
};
use hash2curve::MapToCurve;
use rand_core::TryRng;
use subtle::{
    Choice, ConditionallyNegatable, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess,
    CtOption,
};

#[derive(Clone, Copy, Default)]
pub struct FieldElement(pub(crate) ConstMontyType);

impl Display for FieldElement {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0.retrieve())
    }
}

impl Debug for FieldElement {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "FieldElement({:x})", self.0.retrieve())
    }
}

impl LowerHex for FieldElement {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0.retrieve())
    }
}

impl UpperHex for FieldElement {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:X}", self.0.retrieve())
    }
}

impl BatchInvert for FieldElement {}

impl ConstantTimeEq for FieldElement {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl ConditionallySelectable for FieldElement {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(ConstMontyType::conditional_select(&a.0, &b.0, choice))
    }
}

impl PartialEq for FieldElement {
    fn eq(&self, other: &FieldElement) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for FieldElement {}

impl Reduce<Array<u8, U84>> for FieldElement {
    fn reduce(value: &Array<u8, U84>) -> Self {
        const SEMI_WIDE_MODULUS: NonZero<U704> = NonZero::<U704>::new_unwrap(U704::from_be_hex(
            "0000000000000000000000000000000000000000000000000000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ));
        let mut tmp = Array::<u8, U88>::default();
        tmp[4..].copy_from_slice(&value[..]);

        let mut num = U704::from_be_slice(&tmp[..]);
        num %= SEMI_WIDE_MODULUS;

        let bytes =
            <[u8; 56]>::try_from(&num.to_le_bytes()[..56]).expect("slice is the wrong length");
        FieldElement(ConstMontyType::new(&U448::from_le_slice(&bytes)))
    }
}

impl Reduce<Array<u8, U56>> for FieldElement {
    fn reduce(value: &Array<u8, U56>) -> Self {
        FieldElement::from_bytes(&value.0)
    }
}

impl DefaultIsZeroes for FieldElement {}

impl Add<&FieldElement> for &FieldElement {
    type Output = FieldElement;

    fn add(self, other: &FieldElement) -> FieldElement {
        FieldElement(self.0.add(&other.0))
    }
}

define_add_variants!(
    LHS = FieldElement,
    RHS = FieldElement,
    Output = FieldElement
);

impl AddAssign for FieldElement {
    fn add_assign(&mut self, other: FieldElement) {
        *self = *self + other;
    }
}

impl AddAssign<&FieldElement> for FieldElement {
    fn add_assign(&mut self, other: &FieldElement) {
        *self = *self + *other;
    }
}

impl Sub<&FieldElement> for &FieldElement {
    type Output = FieldElement;

    fn sub(self, other: &FieldElement) -> FieldElement {
        FieldElement(self.0.sub(&other.0))
    }
}

define_sub_variants!(
    LHS = FieldElement,
    RHS = FieldElement,
    Output = FieldElement
);

impl SubAssign for FieldElement {
    fn sub_assign(&mut self, other: FieldElement) {
        *self = *self - other;
    }
}

impl SubAssign<&FieldElement> for FieldElement {
    fn sub_assign(&mut self, other: &FieldElement) {
        *self = *self - *other;
    }
}

impl Mul<&FieldElement> for &FieldElement {
    type Output = FieldElement;

    fn mul(self, other: &FieldElement) -> FieldElement {
        FieldElement(self.0.mul(&other.0))
    }
}

define_mul_variants!(
    LHS = FieldElement,
    RHS = FieldElement,
    Output = FieldElement
);

impl MulAssign<&FieldElement> for FieldElement {
    fn mul_assign(&mut self, other: &FieldElement) {
        *self = *self * *other;
    }
}

impl MulAssign for FieldElement {
    fn mul_assign(&mut self, other: FieldElement) {
        *self = *self * other;
    }
}

impl Neg for &FieldElement {
    type Output = FieldElement;

    fn neg(self) -> FieldElement {
        -*self
    }
}

impl Neg for FieldElement {
    type Output = FieldElement;

    fn neg(self) -> FieldElement {
        Self(self.0.neg())
    }
}

impl MapToCurve for Ed448 {
    type SecurityLevel = U28;
    type FieldElement = FieldElement;
    type Length = U84;

    fn map_to_curve(element: FieldElement) -> EdwardsPoint {
        element.map_to_curve_elligator2().isogeny().to_edwards()
    }
}

impl MapToCurve for Decaf448 {
    type SecurityLevel = U28;
    type FieldElement = FieldElement;
    type Length = U56;

    fn map_to_curve(element: FieldElement) -> DecafPoint {
        DecafPoint(element.map_to_curve_decaf448())
    }
}

impl Sum for FieldElement {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.reduce(Add::add).unwrap_or(Self::ZERO)
    }
}

impl<'a> Sum<&'a FieldElement> for FieldElement {
    fn sum<I: Iterator<Item = &'a FieldElement>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl Product for FieldElement {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.reduce(Mul::mul).unwrap_or(Self::ONE)
    }
}

impl<'a> Product<&'a FieldElement> for FieldElement {
    fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.copied().product()
    }
}

impl Field for FieldElement {
    const ZERO: Self = Self::ZERO;
    const ONE: Self = Self::ONE;

    fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut bytes = [0; 56];

        loop {
            rng.try_fill_bytes(&mut bytes)?;
            if let Some(fe) = Self::from_repr(&bytes).into() {
                return Ok(fe);
            }
        }
    }

    fn square(&self) -> Self {
        self.square()
    }

    fn double(&self) -> Self {
        self.double()
    }

    fn invert(&self) -> CtOption<Self> {
        CtOption::from(self.0.invert()).map(Self)
    }

    fn sqrt(&self) -> CtOption<Self> {
        let sqrt = self.unchecked_sqrt();
        CtOption::new(sqrt, sqrt.square().ct_eq(self))
    }

    fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
        let (result, is_square) = Self::sqrt_ratio(num, div);
        (is_square, result)
    }
}

impl FieldElement {
    pub const A_PLUS_TWO_OVER_FOUR: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000098aa",
    )));
    pub const DECAF_FACTOR: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "22d962fbeb24f7683bf68d722fa26aa0a1f1a7b8a5b8d54b64a2d780968c14ba839a66f4fd6eded260337bf6aa20ce529642ef0f45572736",
    )));
    pub const EDWARDS_D: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffff6756",
    )));
    pub const J: Self = Self(ConstMontyType::new(&U448::from_u64(156326)));
    pub const MINUS_ONE: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
    )));
    pub const NEG_EDWARDS_D: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000098a9",
    )));
    pub const NEG_FOUR_TIMES_TWISTED_D: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000262a8",
    )));
    pub const ONE: Self = Self(ConstMontyType::new(&U448::ONE));
    pub const TWO: Self = Self(ConstMontyType::new(&U448::from_u64(2)));
    pub const TWISTED_D: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffff6755",
    )));
    pub const TWO_TIMES_TWISTED_D: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffffffffffffffffffffffffffffffffffffffffffffffffeceab",
    )));
    pub const Z: Self = Self(ConstMontyType::new(&U448::from_be_hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
    )));
    pub const ZERO: Self = Self(ConstMontyType::new(&U448::ZERO));

    pub fn is_negative(&self) -> Choice {
        self.0.retrieve().is_odd().into()
    }

    pub fn is_zero(&self) -> Choice {
        self.0.is_zero().into()
    }

    /// Inverts a field element
    pub fn invert(&self) -> Self {
        Self(self.0.invert().unwrap_or_default())
    }

    pub fn square(&self) -> Self {
        Self(self.0.square())
    }

    /// Squares a field element  `n` times
    fn square_n<const N: u32>(&self) -> FieldElement {
        let mut result = *self;

        for _ in 0..N {
            result = result.square();
        }

        result
    }

    pub fn is_square(&self) -> Choice {
        !Choice::from(self.0.jacobi_symbol().is_minus_one())
    }

    pub fn unchecked_sqrt(&self) -> FieldElement {
        // Candidate root is y = x^((p+1)/4).
        // We have: (p+1)/4 = 2^446 - 2^222
        let z = *self;
        let zp2 = z.square() * z;
        let zp3 = zp2.square() * z;
        let zp4 = zp3.square() * z;
        let zp7 = zp4.square_n::<3>() * zp3;
        let zp14 = zp7.square_n::<7>() * zp7;
        let zp28 = zp14.square_n::<14>() * zp14;
        let zp56 = zp28.square_n::<28>() * zp28;
        let zp112 = zp56.square_n::<56>() * zp56;
        let zp224 = zp112.square_n::<112>() * zp112;
        zp224.square_n::<222>()
    }

    pub fn to_bytes(self) -> [u8; 56] {
        let mut bytes = [0u8; 56];
        bytes.copy_from_slice(&self.0.retrieve().to_le_bytes()[..56]);
        bytes
    }

    pub fn to_bytes_extended(self) -> [u8; 57] {
        let mut bytes = [0u8; 57];
        bytes[..56].copy_from_slice(&self.to_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8; 56]) -> Self {
        Self(ConstMontyType::new(&U448::from_le_slice(bytes)))
    }

    pub fn from_bytes_extended(bytes: &[u8; 57]) -> Self {
        Self(ConstMontyType::new(&U448::from_le_slice(&bytes[..56])))
    }

    pub fn from_repr(bytes: &[u8; 56]) -> CtOption<Self> {
        let integer = U448::from_le_slice(bytes);
        let is_some = integer.ct_lt(MODULUS::PARAMS.modulus());
        CtOption::new(Self(ConstMontyType::new(&integer)), is_some)
    }

    pub fn double(&self) -> Self {
        Self(self.0.double())
    }

    /// Computes the inverse square root of a field element
    /// Returns the result and a boolean to indicate whether self
    /// was a Quadratic residue
    pub(crate) fn inverse_square_root(&self) -> (FieldElement, Choice) {
        let (mut l0, mut l1, mut l2);

        l1 = self.square();
        l2 = l1 * self;
        l1 = l2.square();
        l2 = l1 * self;
        l1 = l2.square_n::<3>();
        l0 = l2 * l1;
        l1 = l0.square_n::<3>();
        l0 = l2 * l1;
        l2 = l0.square_n::<9>();
        l1 = l0 * l2;
        l0 = l1.square();
        l2 = l0 * self;
        l0 = l2.square_n::<18>();
        l2 = l1 * l0;
        l0 = l2.square_n::<37>();
        l1 = l2 * l0;
        l0 = l1.square_n::<37>();
        l1 = l2 * l0;
        l0 = l1.square_n::<111>();
        l2 = l1 * l0;
        l0 = l2.square();
        l1 = l0 * self;
        l0 = l1.square_n::<223>();
        l1 = l2 * l0;
        l2 = l1.square();
        l0 = l2 * self;

        let is_residue = l0.ct_eq(&FieldElement::ONE);
        (l1, is_residue)
    }

    /// Computes the square root ratio of two elements
    pub(crate) fn sqrt_ratio(u: &FieldElement, v: &FieldElement) -> (FieldElement, Choice) {
        // Compute sqrt(1/(uv))
        let x = *u * v;
        let (inv_sqrt_x, is_res) = x.inverse_square_root();
        // Return u * sqrt(1/(uv)) == sqrt(u/v). However, since this trick only works
        // for u != 0, check for that case explicitly (when u == 0 then inv_sqrt_x
        // will be zero, which is what we want, but is_res will be 0)
        let zero_u = u.ct_eq(&FieldElement::ZERO);
        (inv_sqrt_x * u, zero_u | is_res)
    }

    pub(crate) fn div_by_2(&self) -> FieldElement {
        Self(self.0.div_by_2())
    }

    pub(crate) fn map_to_curve_elligator2(&self) -> AffinePoint {
        let mut t1 = self.square(); // 1.   t1 = u^2
        t1 *= Self::Z; // 2.   t1 = Z * t1              // Z * u^2
        let e1 = t1.ct_eq(&Self::MINUS_ONE); // 3.   e1 = t1 == -1            // exceptional case: Z * u^2 == -1
        t1.conditional_assign(&Self::ZERO, e1); // 4.   t1 = CMOV(t1, 0, e1)     // if t1 == -1, set t1 = 0
        let mut x1 = t1 + Self::ONE; // 5.   x1 = t1 + 1
        x1 = x1.invert(); // 6.   x1 = inv0(x1)
        x1 *= -Self::J; // 7.   x1 = -A * x1             // x1 = -A / (1 + Z * u^2)
        let mut gx1 = x1 + Self::J; // 8.  gx1 = x1 + A
        gx1 *= x1; // 9.  gx1 = gx1 * x1
        gx1 += Self::ONE; // 10. gx1 = gx1 + B
        gx1 *= x1; // 11. gx1 = gx1 * x1            // gx1 = x1^3 + A * x1^2 + B * x1
        let x2 = -x1 - Self::J; // 12.  x2 = -x1 - A
        let gx2 = t1 * gx1; // 13. gx2 = t1 * gx1
        let e2 = gx1.is_square(); // 14.  e2 = is_square(gx1)
        let x = Self::conditional_select(&x2, &x1, e2); // 15.   x = CMOV(x2, x1, e2)    // If is_square(gx1), x = x1, else x = x2
        let y2 = Self::conditional_select(&gx2, &gx1, e2); // 16.  y2 = CMOV(gx2, gx1, e2)  // If is_square(gx1), y2 = gx1, else y2 = gx2
        let mut y = y2.unchecked_sqrt(); // 17.   y = sqrt(y2)
        let e3 = y.is_negative(); // 18.  e3 = sgn0(y) == 1
        y.conditional_negate(e2 ^ e3); //       y = CMOV(-y, y, e2 xor e3)
        AffinePoint { x, y }
    }

    // See https://www.shiftleft.org/papers/decaf/decaf.pdf#section.A.3.
    // Implementation copied from <https://sourceforge.net/p/ed448goldilocks/code/ci/e5cc6240690d3ffdfcbdb1e4e851954b789cd5d9/tree/src/per_curve/elligator.tmpl.c#l28>.
    pub(crate) fn map_to_curve_decaf448(&self) -> TwistedExtendedPoint {
        const ONE_MINUS_TWO_D: FieldElement =
            FieldElement(ConstMontyType::new(&U448::from_u64(78163)));

        let r = -self.square();

        let a = r - Self::ONE;
        let b = a * Self::EDWARDS_D;
        let a = b + Self::ONE;
        let b = b - r;
        let c = a * b;

        let a = r + Self::ONE;
        let n = a * ONE_MINUS_TWO_D;

        let a = c * n;
        let (b, square) = a.inverse_square_root();
        let c = Self::conditional_select(self, &Self::ONE, square);
        let e = b * c;

        let mut a = n * e;
        a.conditional_negate(!a.is_negative() ^ square);

        let c = e * ONE_MINUS_TWO_D;
        let b = c.square();
        let e = r - Self::ONE;
        let c = b * e;
        let mut b = c * n;
        b.conditional_negate(square);
        let b = b - Self::ONE;

        let c = a.square();
        let a = a.double();
        let e = c + Self::ONE;
        let T = a * e;
        let X = a * b;
        let a = Self::ONE - c;
        let Y = e * a;
        let Z = a * b;

        TwistedExtendedPoint { X, Y, Z, T }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elliptic_curve::{bigint::U512, consts::U32};
    use hash2curve::{ExpandMsg, ExpandMsgXof, Expander};
    use hex_literal::hex;
    use proptest::prelude::*;
    use shake::Shake256;

    const P: U512 = U512::from_be_hex(
        "0000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );

    const EDGES: [U512; 16] = [
        U512::ZERO,
        U512::ONE,
        U512::from_u64(2),
        U512::from_be_hex(
            "0000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        U512::from_be_hex(
            "0000000000000000000000000000000000000000000000000000000000000000ffffffffffffffff000000000000000000000000000000000000000000000000",
        ),
        U512::from_be_hex(
            "000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        U512::from_be_hex(
            "000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000ffffffff",
        ),
        U512::from_be_hex(
            "00000000000000007fffffffffffffffffffffffffffffffffffffffffffffffffffffff7fffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        U512::from_be_hex(
            "000000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ff",
        ),
        U512::from_be_hex(
            "0000000000000000ffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        U512::from_be_hex(
            "0000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffe00000000000000000000000000000000000000000000000000000000",
        ),
        U512::from_be_hex(
            "0000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffff0000000000000000",
        ),
        U512::from_be_hex(
            "0000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        ),
        U512::from_be_hex(
            "0000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        U512::from_be_hex(
            "0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000",
        ),
        U512::from_be_hex(
            "0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
    ];

    fn sub_modulus_once(x: U512) -> U512 {
        if x >= P { x.wrapping_sub(&P) } else { x }
    }

    fn add_mod_p(a: U512, b: U512) -> U512 {
        sub_modulus_once(a.wrapping_add(&b))
    }

    fn sub_mod_p(a: U512, b: U512) -> U512 {
        sub_modulus_once(a.wrapping_add(&P).wrapping_sub(&b))
    }

    fn mul_mod_p(a: U512, b: U512) -> U512 {
        let mut product = U512::ZERO;
        for i in (0..448).rev() {
            product = add_mod_p(product, product);
            if b.bit_vartime(i) {
                product = add_mod_p(product, a);
            }
        }
        product
    }

    fn halve_mod_p(a: U512) -> U512 {
        if a.bit_vartime(0) {
            a.wrapping_add(&P).shr_vartime(1)
        } else {
            a.shr_vartime(1)
        }
    }

    fn integer_mod_p(le_bytes: &[u8]) -> U512 {
        let mut integer = U512::ZERO;
        for byte in le_bytes.iter().rev() {
            for i in (0..8).rev() {
                integer = add_mod_p(integer, integer);
                if byte >> i & 1 == 1 {
                    integer = add_mod_p(integer, U512::ONE);
                }
            }
        }
        integer
    }

    fn to_le_bytes(integer: U512) -> [u8; 56] {
        let mut bytes = [0; 56];
        bytes.copy_from_slice(&integer.to_le_bytes()[..56]);
        bytes
    }

    fn to_integer(element: FieldElement) -> U512 {
        integer_mod_p(&element.to_bytes())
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

    fn field_bytes() -> impl Strategy<Value = [u8; 56]> {
        let uniform = any::<[u8; 56]>();
        let near_edge = (0..EDGES.len(), -2i8..=2).prop_map(|(i, offset)| {
            let distance = U512::from_u8(offset.unsigned_abs());
            let integer = if offset < 0 {
                EDGES[i].wrapping_sub(&distance)
            } else {
                EDGES[i].wrapping_add(&distance)
            };
            to_le_bytes(integer)
        });
        let chunks = (
            prop_oneof![Just(28u32), Just(32), Just(56), Just(64)],
            any::<[(u8, u64); 16]>(),
        )
            .prop_map(|(width, chunks)| {
                let mut integer = U512::ZERO;
                for (i, (kind, random)) in (0u32..).zip(chunks) {
                    if i * width < 448 {
                        let chunk = U512::from_u64(chunk_pattern(kind, random, width));
                        integer |= chunk.shl_vartime(i * width);
                    }
                }
                to_le_bytes(integer)
            });
        prop_oneof![uniform, near_edge, chunks]
    }

    fn assert_from_okm(dst: &[u8], msgs: &[(&[u8], [u8; 56], [u8; 56])]) {
        for (msg, expected_u0, expected_u1) in msgs {
            let mut expander = <ExpandMsgXof<Shake256> as ExpandMsg<U32>>::expand_message(
                &[*msg],
                &[dst],
                (84 * 2).try_into().unwrap(),
            )
            .unwrap();

            let mut data = Array::<u8, U84>::default();
            expander.fill_bytes(&mut data).unwrap();
            let u0 = FieldElement::reduce(&data);

            let mut e_u0 = *expected_u0;
            e_u0.reverse();
            let mut e_u1 = *expected_u1;
            e_u1.reverse();

            assert_eq!(u0.to_bytes(), e_u0);
            expander.fill_bytes(&mut data).unwrap();
            let u1 = FieldElement::reduce(&data);
            assert_eq!(u1.to_bytes(), e_u1);
        }
    }

    #[test]
    fn from_okm_curve448() {
        const DST: &[u8] = b"QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_";
        const MSGS: &[(&[u8], [u8; 56], [u8; 56])] = &[
            (b"", hex!("c704c7b3d3b36614cf3eedd0324fe6fe7d1402c50efd16cff89ff63f50938506280d3843478c08e24f7842f4e3ef45f6e3c4897f9d976148"), hex!("c25427dc97fff7a5ad0a78654e2c6c27b1c1127b5b53c7950cd1fd6edd2703646b25f341e73deedfebf022d1d3cecd02b93b4d585ead3ed7")),
            (b"abc", hex!("2dd95593dfee26fe0d218d3d9a0a23d9e1a262fd1d0b602483d08415213e75e2db3c69b0a5bc89e71bcefc8c723d2b6a0cf263f02ad2aa70"), hex!("272e4c79a1290cc6d2bc4f4f9d31bf7fbe956ca303c04518f117d77c0e9d850796fc3e1e2bcb9c75e8eaaded5e150333cae9931868047c9d")),
            (b"abcdef0123456789", hex!("6aab71a38391639f27e49eae8b1cb6b7172a1f478190ece293957e7cdb2391e7cc1c4261970d9c1bbf9c3915438f74fbd7eb5cd4d4d17ace"), hex!("c80b8380ca47a3bcbf76caa75cef0e09f3d270d5ee8f676cde11aedf41aaca6741bd81a86232bd336ccb42efad39f06542bc06a67b65909e")),
            (b"q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", hex!("cb5c27e51f9c18ee8ffdb6be230f4eb4f2c2481963b2293484f08da2241c1ff59f80978e6defe9d70e34abba2fcbe12dc3a1eb2c5d3d2e4a"), hex!("c895e8afecec5466e126fa70fc4aa784b8009063afb10e3ee06a9b22318256aa8693b0c85b955cf2d6540b8ed71e729af1b8d5ca3b116cd7")),
            (b"a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", hex!("8cba93a007bb2c801b1769e026b1fa1640b14a34cf3029db3c7fd6392745d6fec0f7870b5071d6da4402cedbbde28ae4e50ab30e1049a238"), hex!("4223746145069e4b8a981acc3404259d1a2c3ecfed5d864798a89d45f81a2c59e2d40eb1d5f0fe11478cbb2bb30246dd388cb932ad7bb330")),
        ];

        // TODO: This should be `Curve448FieldElement`.
        assert_from_okm(DST, MSGS);
    }

    #[test]
    fn from_okm_edwards448() {
        const DST: &[u8] = b"QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_";
        const MSGS: &[(&[u8], [u8; 56], [u8; 56])] = &[
            (b"", hex!("0847c5ebf957d3370b1f98fde499fb3e659996d9fc9b5707176ade785ba72cd84b8a5597c12b1024be5f510fa5ba99642c4cec7f3f69d3e7"), hex!("f8cbd8a7ae8c8deed071f3ac4b93e7cfcb8f1eac1645d699fd6d3881cb295a5d3006d9449ed7cad412a77a1fe61e84a9e41d59ef384d6f9a")),
            (b"abc", hex!("04d975cd938ab49be3e81703d6a57cca84ed80d2ff6d4756d3f22947fb5b70ab0231f0087cbfb4b7cae73b41b0c9396b356a4831d9a14322"), hex!("2547ca887ac3db7b5fad3a098aa476e90078afe1358af6c63d677d6edfd2100bc004e0f5db94dd2560fc5b308e223241d00488c9ca6b0ef2")),
            (b"abcdef0123456789", hex!("10659ce25588db4e4be6f7c791a79eb21a7f24aaaca76a6ca3b83b80aaf95aa328fe7d569a1ac99f9cd216edf3915d72632f1a8b990e250c"), hex!("9243e5b6c480683fd533e81f4a778349a309ce00bd163a29eb9fa8dbc8f549242bef33e030db21cffacd408d2c4264b93e476c6a8590e7aa")),
            (b"q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", hex!("c80390020e578f009ead417029eff6cd0926110922db63ab98395e3bdfdd5d8a65b1a2b8d495dc8c5e59b7f3518731f7dfc0f93ace5dee4b"), hex!("1c4dc6653a445bbef2add81d8e90a6c8591a788deb91d0d3f1519a2e4a460313041b77c1b0817f2e80b388e5c3e49f37d787dc1f85e4324a")),
            (b"a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", hex!("163c79ab0210a4b5e4f44fb19437ea965bf5431ab233ef16606f0b03c5f16a3feb7d46a5a675ce8f606e9c2bf74ee5336c54a1e54919f13f"), hex!("f99666bde4995c4088333d6c2734687e815f80a99c6da02c47df4b51f6c9d9ed466b4fecf7d9884990a8e0d0be6907fa437e0b1a27f49265")),
        ];

        assert_from_okm(DST, MSGS);
    }

    #[test]
    fn get_constants() {
        let m1 = -FieldElement::ONE;
        assert_eq!(m1, FieldElement::MINUS_ONE);
    }

    #[test]
    fn sqrt() {
        for &n in &[1u8, 4, 9, 16, 25, 36, 49, 64] {
            let mut bytes = [0u8; 56];
            bytes[0] = n;

            let fe = FieldElement::from_bytes(&bytes);
            let sqrt = fe.sqrt().unwrap();
            assert_eq!(sqrt.square(), fe);
        }

        let nine = FieldElement::from_bytes(&[
            0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        let three = FieldElement::from_bytes(&[
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(three, nine.unchecked_sqrt());
    }

    #[test]
    fn from_bytes_reduces_range_ends() {
        let p = to_le_bytes(P);
        let p_minus_one = to_le_bytes(P.wrapping_sub(&U512::ONE));
        let p_plus_one = to_le_bytes(P.wrapping_add(&U512::ONE));
        let mut one = [0; 56];
        one[0] = 1;
        let mut two_pow_224 = [0; 56];
        two_pow_224[28] = 1;

        assert_eq!(FieldElement::from_bytes(&[0; 56]).to_bytes(), [0; 56]);
        assert_eq!(FieldElement::from_bytes(&one).to_bytes(), one);
        assert_eq!(
            FieldElement::from_bytes(&p_minus_one).to_bytes(),
            p_minus_one
        );
        assert_eq!(FieldElement::from_bytes(&p).to_bytes(), [0; 56]);
        assert_eq!(FieldElement::from_bytes(&p_plus_one).to_bytes(), one);
        assert_eq!(
            FieldElement::from_bytes(&[0xff; 56]).to_bytes(),
            two_pow_224
        );

        assert_eq!(FieldElement::from_bytes(&[0; 56]), FieldElement::ZERO);
        assert_eq!(FieldElement::from_bytes(&one), FieldElement::ONE);
        assert_eq!(
            FieldElement::from_bytes(&p_minus_one),
            FieldElement::MINUS_ONE
        );
        assert_eq!(FieldElement::from_bytes(&p), FieldElement::ZERO);
    }

    #[test]
    fn from_repr_refuses_non_canonical_range_ends() {
        let p = to_le_bytes(P);
        let p_minus_one = to_le_bytes(P.wrapping_sub(&U512::ONE));
        let p_plus_one = to_le_bytes(P.wrapping_add(&U512::ONE));

        assert_eq!(
            FieldElement::from_repr(&[0; 56]).unwrap(),
            FieldElement::ZERO
        );
        assert_eq!(
            FieldElement::from_repr(&p_minus_one).unwrap(),
            FieldElement::MINUS_ONE
        );
        assert!(bool::from(FieldElement::from_repr(&p).is_none()));
        assert!(bool::from(FieldElement::from_repr(&p_plus_one).is_none()));
        assert!(bool::from(FieldElement::from_repr(&[0xff; 56]).is_none()));
    }

    #[test]
    fn edge_pairs_match_integer_arithmetic() {
        for a in EDGES {
            for b in EDGES {
                let (a, b) = (to_le_bytes(a), to_le_bytes(b));
                let (x, y) = (FieldElement::from_bytes(&a), FieldElement::from_bytes(&b));
                let (a, b) = (integer_mod_p(&a), integer_mod_p(&b));

                assert_eq!((x + y).to_bytes(), to_le_bytes(add_mod_p(a, b)));
                assert_eq!((x - y).to_bytes(), to_le_bytes(sub_mod_p(a, b)));
                assert_eq!((x * y).to_bytes(), to_le_bytes(mul_mod_p(a, b)));
            }
        }
    }

    proptest! {
        #[test]
        fn from_bytes_matches_integer_reduction(a in field_bytes()) {
            let x = FieldElement::from_bytes(&a);
            prop_assert_eq!(x.to_bytes(), to_le_bytes(integer_mod_p(&a)));
            prop_assert_eq!(
                bool::from(FieldElement::from_repr(&a).is_some()),
                x.to_bytes() == a
            );
        }

        #[test]
        fn add_matches_integer_arithmetic(a in field_bytes(), b in field_bytes()) {
            let sum = FieldElement::from_bytes(&a) + FieldElement::from_bytes(&b);
            let expected = add_mod_p(integer_mod_p(&a), integer_mod_p(&b));
            prop_assert_eq!(sum.to_bytes(), to_le_bytes(expected));
        }

        #[test]
        fn sub_matches_integer_arithmetic(a in field_bytes(), b in field_bytes()) {
            let difference = FieldElement::from_bytes(&a) - FieldElement::from_bytes(&b);
            let expected = sub_mod_p(integer_mod_p(&a), integer_mod_p(&b));
            prop_assert_eq!(difference.to_bytes(), to_le_bytes(expected));
        }

        #[test]
        fn mul_matches_integer_arithmetic(a in field_bytes(), b in field_bytes()) {
            let product = FieldElement::from_bytes(&a) * FieldElement::from_bytes(&b);
            let expected = mul_mod_p(integer_mod_p(&a), integer_mod_p(&b));
            prop_assert_eq!(product.to_bytes(), to_le_bytes(expected));
        }

        #[test]
        fn square_matches_integer_arithmetic(a in field_bytes()) {
            let square = FieldElement::from_bytes(&a).square();
            let a = integer_mod_p(&a);
            prop_assert_eq!(square.to_bytes(), to_le_bytes(mul_mod_p(a, a)));
        }

        #[test]
        fn neg_matches_integer_arithmetic(a in field_bytes()) {
            let negated = -FieldElement::from_bytes(&a);
            let expected = sub_mod_p(U512::ZERO, integer_mod_p(&a));
            prop_assert_eq!(negated.to_bytes(), to_le_bytes(expected));
        }

        #[test]
        fn double_matches_integer_arithmetic(a in field_bytes()) {
            let doubled = FieldElement::from_bytes(&a).double();
            let a = integer_mod_p(&a);
            prop_assert_eq!(doubled.to_bytes(), to_le_bytes(add_mod_p(a, a)));
        }

        #[test]
        fn div_by_2_matches_integer_arithmetic(a in field_bytes()) {
            let halved = FieldElement::from_bytes(&a).div_by_2();
            let expected = halve_mod_p(integer_mod_p(&a));
            prop_assert_eq!(halved.to_bytes(), to_le_bytes(expected));
        }

        #[test]
        fn is_negative_matches_integer_parity(a in field_bytes()) {
            let is_negative = FieldElement::from_bytes(&a).is_negative();
            prop_assert_eq!(bool::from(is_negative), integer_mod_p(&a).bit_vartime(0));
        }

        #[test]
        fn invert_matches_integer_arithmetic(a in field_bytes()) {
            let x = FieldElement::from_bytes(&a);
            let a = integer_mod_p(&a);
            let inverse = x.invert();
            let checked = Option::<FieldElement>::from(Field::invert(&x));

            if a == U512::ZERO {
                prop_assert_eq!(inverse.to_bytes(), [0; 56]);
                prop_assert_eq!(checked, None);
            } else {
                prop_assert_eq!(mul_mod_p(a, to_integer(inverse)), U512::ONE);
                prop_assert_eq!(checked, Some(inverse));
            }
        }

        #[test]
        fn sqrt_matches_integer_arithmetic(a in field_bytes()) {
            let a = integer_mod_p(&a);
            let square = mul_mod_p(a, a);
            let non_square = sub_mod_p(U512::ZERO, square);

            let x = FieldElement::from_bytes(&to_le_bytes(square));
            let root = to_integer(x.sqrt().unwrap());
            prop_assert!(root == a || root == sub_mod_p(U512::ZERO, a));
            prop_assert!(bool::from(x.is_square()));

            let x = FieldElement::from_bytes(&to_le_bytes(non_square));
            prop_assert_eq!(bool::from(x.sqrt().is_some()), a == U512::ZERO);
            prop_assert_eq!(bool::from(x.is_square()), a == U512::ZERO);
        }

        #[test]
        fn inverse_square_root_matches_integer_arithmetic(a in field_bytes()) {
            let a = integer_mod_p(&a);
            let square = mul_mod_p(a, a);
            let non_square = sub_mod_p(U512::ZERO, square);

            let x = FieldElement::from_bytes(&to_le_bytes(square));
            let (root, is_square) = x.inverse_square_root();
            let root = to_integer(root);
            prop_assert_eq!(bool::from(is_square), a != U512::ZERO);
            if a == U512::ZERO {
                prop_assert_eq!(root, U512::ZERO);
            } else {
                prop_assert_eq!(mul_mod_p(mul_mod_p(root, root), square), U512::ONE);
            }

            let x = FieldElement::from_bytes(&to_le_bytes(non_square));
            prop_assert!(!bool::from(x.inverse_square_root().1));
        }

        #[test]
        fn sqrt_ratio_matches_integer_arithmetic(a in field_bytes(), v in field_bytes()) {
            let (a, v) = (integer_mod_p(&a), integer_mod_p(&v));
            prop_assume!(v != U512::ZERO);
            let u = mul_mod_p(mul_mod_p(a, a), v);
            let divisor = FieldElement::from_bytes(&to_le_bytes(v));

            let numerator = FieldElement::from_bytes(&to_le_bytes(u));
            let (root, is_square) = FieldElement::sqrt_ratio(&numerator, &divisor);
            let root = to_integer(root);
            prop_assert!(bool::from(is_square));
            prop_assert_eq!(mul_mod_p(mul_mod_p(root, root), v), u);

            let numerator = FieldElement::from_bytes(&to_le_bytes(sub_mod_p(U512::ZERO, u)));
            let (_, is_square) = FieldElement::sqrt_ratio(&numerator, &divisor);
            prop_assert_eq!(bool::from(is_square), a == U512::ZERO);
        }

        #[test]
        fn reduce_matches_integer_reduction(be_bytes in any::<[u8; 84]>()) {
            let mut le_bytes = be_bytes;
            le_bytes.reverse();
            let reduced = FieldElement::reduce(&Array::<u8, U84>::from(be_bytes));
            prop_assert_eq!(reduced.to_bytes(), to_le_bytes(integer_mod_p(&le_bytes)));
        }
    }
}
