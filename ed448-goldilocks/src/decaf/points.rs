use crate::curve::twedwards::extended::ExtendedPoint;
use crate::field::FieldElement;
use crate::*;

use core::fmt::{Display, Formatter, LowerHex, Result as FmtResult, UpperHex};
use elliptic_curve::{
    CurveGroup, Error, Generate, Group,
    array::Array,
    consts::{U56, U112},
    ctutils,
    group::{GroupEncoding, cofactor::CofactorGroup, prime::PrimeGroup},
    ops::LinearCombination,
    point::NonIdentity,
};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use subtle::{Choice, ConditionallyNegatable, ConditionallySelectable, ConstantTimeEq, CtOption};

/// The bytes representation of a compressed point
pub type DecafPointBytes = [u8; 56];
/// The group bytes representation
pub type DecafPointRepr = Array<u8, U56>;

/// A Decaf point in the Twisted Edwards curve
#[derive(Copy, Clone, Debug)]
pub struct DecafPoint(pub(crate) ExtendedPoint);

impl DecafPoint {
    /// The generator point
    pub const GENERATOR: DecafPoint = DecafPoint(TWISTED_EDWARDS_BASE_POINT);
    /// The identity point
    pub const IDENTITY: DecafPoint = DecafPoint(ExtendedPoint::IDENTITY);

    /// Check if the point is the identity
    #[must_use]
    pub fn is_identity(&self) -> Choice {
        self.ct_eq(&DecafPoint::IDENTITY)
    }

    /// Add two points
    #[must_use]
    pub fn add(&self, other: &DecafPoint) -> DecafPoint {
        DecafPoint(self.0.add_extended(&other.0).to_extended())
    }

    /// Subtract two points
    #[must_use]
    pub fn sub(&self, other: &DecafPoint) -> DecafPoint {
        DecafPoint(self.0.sub_extended(&other.0).to_extended())
    }

    /// Compress this point
    #[must_use]
    pub fn compress(&self) -> CompressedDecaf {
        let X = self.0.X;
        // let Y = self.0.Y;
        let Z = self.0.Z;
        let T = self.0.T;

        let XX_TT = (X + T) * (X - T);

        let (isr, _) = (X.square() * XX_TT * FieldElement::NEG_EDWARDS_D).inverse_square_root();
        let mut ratio = isr * XX_TT;
        let altx = ratio * FieldElement::DECAF_FACTOR; // Sign choice
        ratio.conditional_negate(altx.is_negative());
        let k = ratio * Z - T;

        let mut s = k * FieldElement::NEG_EDWARDS_D * isr * X;
        s.conditional_negate(s.is_negative());

        CompressedDecaf(s.to_bytes())
    }

    /// Construct a `DecafPoint` from 112 bytes of data.
    ///
    /// If the input bytes are uniformly distributed, the resulting
    /// point will be uniformly distributed over the group, and its
    /// discrete log with respect to other points is unknown.
    ///
    /// Implements map to curve according
    /// see <https://datatracker.ietf.org/doc/rfc9380/>
    /// section 5.3.4 by splitting the input into two 56-byte halves,
    /// then applies the decaf448_map to each, and adds the results.
    #[must_use]
    pub fn from_uniform_bytes(bytes: &[u8; 112]) -> Self {
        let bytes: &Array<u8, U112> = bytes.into();
        let (lo, hi) = bytes.split_ref::<U56>();
        let u0 = FieldElement::from_bytes(&lo.0);
        let u1 = FieldElement::from_bytes(&hi.0);
        let q0 = u0.map_to_curve_decaf448();
        let q1 = u1.map_to_curve_decaf448();
        Self(q0.add_extended(&q1).to_extended())
    }

    /// DEPRECATED: Return a `DecafPoint` chosen uniformly at random using a user-provided RNG.
    ///
    /// Use the [`Generate`] trait instead.
    #[deprecated(since = "0.14.0", note = "use the `Generate` trait instead")]
    pub fn random(mut rng: impl CryptoRng) -> Self {
        let mut uniform_bytes = [0u8; 112];
        rng.fill_bytes(&mut uniform_bytes);
        Self::from_uniform_bytes(&uniform_bytes)
    }
}

impl Default for DecafPoint {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Display for DecafPoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "{{ X: {}, Y: {}, Z: {}, T: {} }}",
            self.0.X, self.0.Y, self.0.Z, self.0.T
        )
    }
}

impl LowerHex for DecafPoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "{{ X: {:x}, Y: {:x}, Z: {:x}, T: {:x} }}",
            self.0.X, self.0.Y, self.0.Z, self.0.T
        )
    }
}

impl UpperHex for DecafPoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "{{ X: {:X}, Y: {:X}, Z: {:X}, T: {:X} }}",
            self.0.X, self.0.Y, self.0.Z, self.0.T
        )
    }
}

impl ConstantTimeEq for DecafPoint {
    fn ct_eq(&self, other: &DecafPoint) -> Choice {
        (self.0.X * other.0.Y).ct_eq(&(self.0.Y * other.0.X))
    }
}

impl ConditionallySelectable for DecafPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        DecafPoint(ExtendedPoint {
            X: FieldElement::conditional_select(&a.0.X, &b.0.X, choice),
            Y: FieldElement::conditional_select(&a.0.Y, &b.0.Y, choice),
            Z: FieldElement::conditional_select(&a.0.Z, &b.0.Z, choice),
            T: FieldElement::conditional_select(&a.0.T, &b.0.T, choice),
        })
    }
}

impl ctutils::CtEq for DecafPoint {
    fn ct_eq(&self, other: &Self) -> ctutils::Choice {
        ConstantTimeEq::ct_eq(self, other).into()
    }
}

impl ctutils::CtSelect for DecafPoint {
    fn ct_select(&self, other: &Self, choice: ctutils::Choice) -> Self {
        ConditionallySelectable::conditional_select(self, other, choice.into())
    }
}

impl Eq for DecafPoint {}
impl PartialEq for DecafPoint {
    fn eq(&self, other: &DecafPoint) -> bool {
        self.ct_eq(other).into()
    }
}

impl From<DecafPoint> for DecafPointBytes {
    fn from(point: DecafPoint) -> DecafPointBytes {
        point.compress().0
    }
}

impl From<&DecafPoint> for DecafPointBytes {
    fn from(compressed: &DecafPoint) -> DecafPointBytes {
        Self::from(*compressed)
    }
}

#[cfg(feature = "alloc")]
impl From<DecafPoint> for Vec<u8> {
    fn from(compressed: DecafPoint) -> Vec<u8> {
        Self::from(&compressed)
    }
}

#[cfg(feature = "alloc")]
impl From<&DecafPoint> for Vec<u8> {
    fn from(point: &DecafPoint) -> Vec<u8> {
        point.compress().0.to_vec()
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<Vec<u8>> for DecafPoint {
    type Error = &'static str;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_slice())
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<&Vec<u8>> for DecafPoint {
    type Error = &'static str;

    fn try_from(bytes: &Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_slice())
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<&[u8]> for DecafPoint {
    type Error = &'static str;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let compressed =
            <DecafPointBytes>::try_from(bytes).map_err(|_| "bytes is not the correct length")?;
        Self::try_from(compressed)
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<Box<[u8]>> for DecafPoint {
    type Error = &'static str;

    fn try_from(bytes: Box<[u8]>) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_ref())
    }
}

impl TryFrom<DecafPointBytes> for DecafPoint {
    type Error = &'static str;

    fn try_from(bytes: DecafPointBytes) -> Result<Self, Self::Error> {
        let pt = CompressedDecaf(bytes);
        Option::<DecafPoint>::from(pt.decompress()).ok_or("Invalid point encoding")
    }
}

impl TryFrom<&DecafPointBytes> for DecafPoint {
    type Error = &'static str;

    fn try_from(bytes: &DecafPointBytes) -> Result<Self, Self::Error> {
        Self::try_from(*bytes)
    }
}

impl Generate for DecafPoint {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut uniform_bytes = [0u8; 112];
        rng.try_fill_bytes(&mut uniform_bytes)?;
        Ok(Self::from_uniform_bytes(&uniform_bytes))
    }
}

impl Group for DecafPoint {
    type Scalar = DecafScalar;

    fn try_random<R>(rng: &mut R) -> Result<Self, R::Error>
    where
        R: TryRng + ?Sized,
    {
        let mut bytes = DecafPointRepr::default();

        loop {
            rng.try_fill_bytes(&mut bytes)?;
            if let Some(point) = Self::from_bytes(&bytes)
                .into_option()
                .filter(|&point| point != Self::IDENTITY)
            {
                return Ok(point);
            }
        }
    }

    fn identity() -> Self {
        Self::IDENTITY
    }

    fn generator() -> Self {
        Self::GENERATOR
    }

    fn is_identity(&self) -> Choice {
        self.ct_eq(&Self::IDENTITY)
    }

    fn double(&self) -> Self {
        Self(self.0.to_extensible().double().to_extended())
    }
}

impl GroupEncoding for DecafPoint {
    type Repr = DecafPointRepr;

    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        let pt = CompressedDecaf(*(bytes.as_ref()));
        pt.decompress()
    }

    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        let pt = CompressedDecaf(*(bytes.as_ref()));
        pt.decompress()
    }

    fn to_bytes(&self) -> Self::Repr {
        DecafPointRepr::from(self.compress().0)
    }
}

impl CofactorGroup for DecafPoint {
    type Subgroup = DecafPoint;

    fn clear_cofactor(&self) -> Self::Subgroup {
        *self
    }

    fn into_subgroup(self) -> CtOption<Self::Subgroup> {
        CtOption::new(self, Choice::from(1))
    }

    fn is_torsion_free(&self) -> Choice {
        Choice::from(1)
    }
}

impl PrimeGroup for DecafPoint {}

impl<const N: usize> LinearCombination<[(DecafPoint, DecafScalar); N]> for DecafPoint {}

impl LinearCombination<[(DecafPoint, DecafScalar)]> for DecafPoint {}

impl CurveGroup for DecafPoint {
    type Affine = DecafAffinePoint;

    fn to_affine(&self) -> Self::Affine {
        DecafAffinePoint(self.0.to_extensible().to_affine())
    }
}

impl From<EdwardsPoint> for DecafPoint {
    fn from(point: EdwardsPoint) -> Self {
        Self(point.to_twisted().to_extended())
    }
}

impl From<&EdwardsPoint> for DecafPoint {
    fn from(point: &EdwardsPoint) -> Self {
        Self(point.to_twisted().to_extended())
    }
}

impl From<DecafPoint> for EdwardsPoint {
    fn from(point: DecafPoint) -> Self {
        point.0.to_untwisted()
    }
}

impl From<&DecafPoint> for EdwardsPoint {
    fn from(point: &DecafPoint) -> Self {
        point.0.to_untwisted()
    }
}

impl From<DecafAffinePoint> for DecafPoint {
    fn from(point: DecafAffinePoint) -> Self {
        Self(point.0.to_extended())
    }
}

impl From<&DecafAffinePoint> for DecafPoint {
    fn from(point: &DecafAffinePoint) -> Self {
        Self(point.0.to_extended())
    }
}

impl From<DecafPoint> for DecafAffinePoint {
    fn from(point: DecafPoint) -> Self {
        DecafAffinePoint(point.0.to_extensible().to_affine())
    }
}

impl From<&DecafPoint> for DecafAffinePoint {
    fn from(point: &DecafPoint) -> Self {
        DecafAffinePoint(point.0.to_extensible().to_affine())
    }
}

impl elliptic_curve::zeroize::DefaultIsZeroes for DecafPoint {}

/// A compressed decaf point
#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub struct CompressedDecaf(pub DecafPointBytes);

impl Default for CompressedDecaf {
    fn default() -> CompressedDecaf {
        Self::IDENTITY
    }
}

impl ConstantTimeEq for CompressedDecaf {
    fn ct_eq(&self, other: &CompressedDecaf) -> Choice {
        self.as_bytes().ct_eq(other.as_bytes())
    }
}

impl ConditionallySelectable for CompressedDecaf {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut bytes = [0u8; 56];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::conditional_select(&a.0[i], &b.0[i], choice);
        }
        Self(bytes)
    }
}

impl PartialEq for CompressedDecaf {
    fn eq(&self, other: &CompressedDecaf) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for CompressedDecaf {}

impl From<CompressedDecaf> for DecafPointBytes {
    fn from(compressed: CompressedDecaf) -> DecafPointBytes {
        compressed.0
    }
}

impl From<&CompressedDecaf> for DecafPointBytes {
    fn from(compressed: &CompressedDecaf) -> DecafPointBytes {
        Self::from(*compressed)
    }
}

#[cfg(feature = "alloc")]
impl From<CompressedDecaf> for Vec<u8> {
    fn from(compressed: CompressedDecaf) -> Vec<u8> {
        Self::from(&compressed)
    }
}

#[cfg(feature = "alloc")]
impl From<&CompressedDecaf> for Vec<u8> {
    fn from(compressed: &CompressedDecaf) -> Vec<u8> {
        compressed.0.to_vec()
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<Vec<u8>> for CompressedDecaf {
    type Error = &'static str;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_slice())
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<&Vec<u8>> for CompressedDecaf {
    type Error = &'static str;

    fn try_from(bytes: &Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_slice())
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<&[u8]> for CompressedDecaf {
    type Error = &'static str;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let compressed = <DecafPointBytes>::try_from(bytes).map_err(|_| "invalid length")?;
        Self::try_from(compressed)
    }
}

#[cfg(feature = "alloc")]
impl TryFrom<Box<[u8]>> for CompressedDecaf {
    type Error = &'static str;

    fn try_from(bytes: Box<[u8]>) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_ref())
    }
}

impl TryFrom<DecafPointBytes> for CompressedDecaf {
    type Error = &'static str;

    fn try_from(bytes: DecafPointBytes) -> Result<Self, Self::Error> {
        let pt = CompressedDecaf(bytes);
        let _ = Option::<DecafPoint>::from(pt.decompress()).ok_or("Invalid point encoding")?;
        Ok(pt)
    }
}

impl TryFrom<&DecafPointBytes> for CompressedDecaf {
    type Error = &'static str;

    fn try_from(bytes: &DecafPointBytes) -> Result<Self, Self::Error> {
        Self::try_from(*bytes)
    }
}

impl AsRef<DecafPointBytes> for CompressedDecaf {
    fn as_ref(&self) -> &DecafPointBytes {
        &self.0
    }
}

#[cfg(feature = "serde")]
impl serdect::serde::Serialize for CompressedDecaf {
    fn serialize<S: serdect::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serdect::slice::serialize_hex_lower_or_bin(&self.0, s)
    }
}

#[cfg(feature = "serde")]
impl<'de> serdect::serde::Deserialize<'de> for CompressedDecaf {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serdect::serde::Deserializer<'de>,
    {
        let mut bytes = [0u8; 56];
        serdect::array::deserialize_hex_or_bin(&mut bytes, d)?;
        Self::try_from(bytes).map_err(serdect::serde::de::Error::custom)
    }
}

impl elliptic_curve::zeroize::DefaultIsZeroes for CompressedDecaf {}

impl CompressedDecaf {
    /// The compressed generator point
    pub const GENERATOR: Self = Self([
        102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102,
        102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51,
        51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51,
    ]);
    /// The compressed identity point
    pub const IDENTITY: Self = Self([0u8; 56]);

    /// Decompress a point if it is valid
    #[must_use]
    pub fn decompress(&self) -> CtOption<DecafPoint> {
        let s = FieldElement::from_bytes(&self.0);
        //XX: Check for canonical encoding and sign,
        // Copied this check from Dalek: The From_bytes function does not throw an error, if the bytes exceed the prime.
        // However, to_bytes reduces the Field element before serialising
        // So we can use to_bytes -> from_bytes and if the representations are the same, then the element was already in reduced form
        let s_bytes_check = s.to_bytes();
        let s_encoding_is_canonical = s_bytes_check[..].ct_eq(&self.0);
        let s_is_negative = s.is_negative();
        // if s_encoding_is_canonical.unwrap_u8() == 0u8 || s.is_negative().unwrap_u8() == 1u8 {
        //     return None;
        // }

        let ss = s.square();
        let u1 = FieldElement::ONE - ss;
        let u2 = FieldElement::ONE + ss;
        let u1_sqr = u1.square();

        let v = ss * (FieldElement::NEG_FOUR_TIMES_TWISTED_D) + u1_sqr; // XXX: constantify please

        let (I, ok) = (v * u1_sqr).inverse_square_root();

        let Dx = I * u1;
        let Dxs = s.double() * Dx;

        let mut X = (Dxs * I) * v;
        let k = Dxs * FieldElement::DECAF_FACTOR;
        X.conditional_negate(k.is_negative());

        let Y = Dx * u2;
        let Z = FieldElement::ONE;
        let T = X * Y;
        let pt = ExtendedPoint { X, Y, Z, T };

        CtOption::new(
            DecafPoint(pt),
            ok & pt.is_on_curve() & s_encoding_is_canonical & !s_is_negative,
        )
    }

    /// Get the bytes of this compressed point
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The constant-time alternative is available at [`NonIdentity::new()`].
impl TryFrom<DecafPoint> for NonIdentity<DecafPoint> {
    type Error = Error;

    fn try_from(point: DecafPoint) -> Result<Self, Error> {
        NonIdentity::new(point).into_option().ok_or(Error)
    }
}

impl From<NonIdentity<DecafPoint>> for DecafPoint {
    fn from(decaf: NonIdentity<DecafPoint>) -> Self {
        decaf.to_point()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::TWISTED_EDWARDS_BASE_POINT;
    use hash2curve::ExpandMsgXof;
    use shake::Shake256;

    #[test]
    fn test_edwards_decaf_operations() {
        // Basic test that if P1 + P2 = P3
        // Then Decaf(P1) + Decaf(P2) = Decaf(P3)

        let P = TWISTED_EDWARDS_BASE_POINT;

        let P2 = P.to_extensible().double().to_extended();
        let P3 = P2.add_extended(&P).to_extended();

        // Encode and decode to make them Decaf points
        let Decaf_P = DecafPoint(P).compress().decompress().unwrap();
        let Decaf_P2 = DecafPoint(P2).compress().decompress().unwrap();
        let expected_Decaf_P3 = DecafPoint(P3).compress().decompress().unwrap();

        // Adding the DecafPoint should be the same as adding the Edwards points and encoding the result as Decaf
        let Decaf_P3 = Decaf_P + Decaf_P2;

        assert_eq!(Decaf_P3, expected_Decaf_P3);
    }

    #[test]
    fn test_identity() {
        // Basic test to check the identity is being encoded properly
        let compress_identity = DecafPoint::IDENTITY.compress();
        assert!(compress_identity == CompressedDecaf::IDENTITY)
    }

    #[test]
    fn test_invalid_point() {
        // Test that the identity point is not on the curve
        let all_ones = CompressedDecaf([1u8; 56]);
        assert_eq!(all_ones.decompress().is_none().unwrap_u8(), 1u8);
        let all_twos = CompressedDecaf([2u8; 56]);
        assert_eq!(all_twos.decompress().is_none().unwrap_u8(), 1u8);
    }

    #[test]
    fn test_hash_to_curve() {
        let msg = b"Hello, world!";
        let point = hash2curve::hash_from_bytes::<Decaf448, ExpandMsgXof<Shake256>>(
            &[msg],
            &[b"test_hash_to_curve"],
        )
        .unwrap();
        assert_eq!(point.0.is_on_curve().unwrap_u8(), 1u8);
        assert_ne!(point, DecafPoint::IDENTITY);
        assert_ne!(point, DecafPoint::GENERATOR);
    }

    // TODO: uncomment once elliptic-curve-tools is updated to match elliptic-curve 0.14
    // #[test]
    // fn test_sum_of_products() { use elliptic_curve_tools::SumOfProducts; let values = [ (Scalar::from(8u8), DecafPoint::GENERATOR), (Scalar::from(9u8), DecafPoint::GENERATOR), (Scalar::from(10u8), DecafPoint::GENERATOR), (Scalar::from(11u8), DecafPoint::GENERATOR), (Scalar::from(12u8), DecafPoint::GENERATOR), ]; let expected = DecafPoint::GENERATOR * Scalar::from(50u8); let result = DecafPoint::sum_of_products(&values); assert_eq!(result, expected); }
    //
    // #[test]
    // fn test_sum_of_products2() {
    //     use elliptic_curve_tools::SumOfProducts;
    //     use rand_core::SeedableRng;
    //
    //     const TESTS: usize = 5;
    //     const CHUNKS: usize = 10;
    //     let mut rng = rand_chacha::ChaCha8Rng::from_seed([3u8; 32]);
    //
    //     for _ in 0..TESTS {
    //         let scalars = (0..CHUNKS)
    //             .map(|_| Scalar::random(&mut rng))
    //             .collect::<Vec<_>>();
    //         let points = (0..CHUNKS)
    //             .map(|_| DecafPoint::random(&mut rng))
    //             .collect::<Vec<_>>();
    //
    //         let input = scalars
    //             .iter()
    //             .zip(points.iter())
    //             .map(|(&s, &p)| (s, p))
    //             .collect::<Vec<_>>();
    //         let rhs = DecafPoint::sum_of_products(&input);
    //
    //         let expected = points
    //             .iter()
    //             .zip(scalars.iter())
    //             .fold(DecafPoint::IDENTITY, |acc, (&p, &s)| acc + (p * s));
    //
    //         assert_eq!(rhs, expected);
    //     }
    // }
}
