use crate::rng::{PrivateRng, PublicRng};
use checkct_macros::checkct;
use core::hint::black_box;
use ed448_goldilocks::{
    AffinePoint, CompressedDecaf, CompressedEdwardsY, Decaf448, DecafPoint, DecafScalar, Ed448,
    EdwardsPoint, EdwardsScalar, MontgomeryPoint, ORDER, PreHasherXof, SigningKey,
    elliptic_curve::{
        Field,
        array::{
            Array, ArraySize,
            typenum::{U56, U57, U64, U84, U112, U114},
        },
        bigint::{Limb, U448},
        group::GroupEncoding,
        ops::Reduce,
        scalar::FromUintUnchecked,
    },
    hash2curve::{GroupDigest, MapToCurve},
    shake::{Shake256, digest::Update},
    subtle::{Choice, ConditionallySelectable},
};
use x448::{PublicKey, StaticSecret};

type FieldElement = <Ed448 as MapToCurve>::FieldElement;

const DST: &[u8] = b"QUUX-V01-CS02-with-checkct";

fn secret_bytes<N: ArraySize>() -> Array<u8, N> {
    let mut bytes = Array::default();
    PrivateRng.fill_bytes(&mut bytes);
    bytes
}

fn public_bytes<N: ArraySize>() -> Array<u8, N> {
    let mut bytes = Array::default();
    PublicRng.fill_bytes(&mut bytes);
    bytes
}

fn secret_field_element() -> FieldElement {
    FieldElement::reduce(&secret_bytes::<U56>())
}

/// Returns a secret integer below the group order, reduced without a secret-dependent branch.
fn secret_uint() -> U448 {
    let mut bytes = secret_bytes::<U56>();
    bytes[55] &= 0x3f;
    let x = U448::from_le_slice(&bytes);
    let (reduced, borrow) = x.borrowing_sub(&ORDER, Limb::ZERO);
    let is_canonical = Choice::from((borrow.0 >> (Limb::BITS - 1)) as u8);
    U448::conditional_select(&reduced, &x, is_canonical)
}

fn secret_scalar() -> EdwardsScalar {
    EdwardsScalar::from_uint_unchecked(secret_uint())
}

fn secret_decaf_scalar() -> DecafScalar {
    DecafScalar::from_uint_unchecked(secret_uint())
}

/// Returns a secret point, doubled so that all four coordinates depend on the secret.
fn secret_point() -> EdwardsPoint {
    CompressedEdwardsY(secret_bytes::<U57>().into())
        .decompress_unchecked()
        .unwrap_or(AffinePoint::IDENTITY)
        .to_edwards()
        .double()
}

fn secret_decaf_point() -> DecafPoint {
    let point = CompressedDecaf(secret_bytes::<U56>().0)
        .decompress()
        .unwrap_or(DecafPoint::IDENTITY);
    point + point
}

fn signing_key() -> SigningKey {
    SigningKey::from(&secret_bytes::<U57>())
}

fn static_secret() -> StaticSecret {
    StaticSecret::from(secret_bytes::<U56>().0)
}

macro_rules! probe {
    ($name:ident, $body:expr) => {
        #[checkct]
        pub fn $name() {
            // Generated BINSEC scripts reference both RNG hooks.
            black_box(PublicRng.next_u32());
            let _ = black_box($body);
        }
    };
}

probe!(field_add, secret_field_element() + secret_field_element());
probe!(field_sub, secret_field_element() - secret_field_element());
probe!(field_neg, -secret_field_element());
probe!(field_mul, secret_field_element() * secret_field_element());
probe!(field_square, Field::square(&secret_field_element()));
probe!(field_invert, Field::invert(&secret_field_element()));
probe!(field_sqrt, Field::sqrt(&secret_field_element()));
probe!(
    field_sqrt_ratio,
    <FieldElement as Field>::sqrt_ratio(&secret_field_element(), &secret_field_element())
);
probe!(
    field_reduce_wide,
    FieldElement::reduce(&secret_bytes::<U84>())
);

probe!(
    scalar_from_bytes_mod_order,
    EdwardsScalar::from_bytes_mod_order(&secret_bytes::<U57>())
);
probe!(
    scalar_from_bytes_mod_order_wide,
    EdwardsScalar::from_bytes_mod_order_wide(&secret_bytes::<U114>())
);
probe!(
    decaf_scalar_from_bytes_mod_order_wide,
    DecafScalar::from_bytes_mod_order_wide(&secret_bytes::<U112>())
);
probe!(
    scalar_reduce_wide,
    EdwardsScalar::reduce(&secret_bytes::<U84>())
);
probe!(
    decaf_scalar_reduce_wide,
    DecafScalar::reduce(&secret_bytes::<U64>())
);
probe!(scalar_add, secret_scalar() + secret_scalar());
probe!(scalar_sub, secret_scalar() - secret_scalar());
probe!(scalar_mul, secret_scalar() * secret_scalar());
probe!(scalar_square, secret_scalar().square());
probe!(scalar_invert, secret_scalar().invert());
probe!(scalar_div_by_2, secret_scalar().div_by_2());
probe!(scalar_bits, secret_scalar().bits());

probe!(edwards_add, secret_point() + secret_point());
probe!(edwards_double, secret_point().double());
probe!(edwards_to_bytes, secret_point().to_bytes());
probe!(
    edwards_mul_by_generator,
    EdwardsPoint::GENERATOR * secret_scalar()
);

probe!(decaf_add, secret_decaf_point() + secret_decaf_point());
probe!(decaf_compress, secret_decaf_point().compress());
probe!(
    decaf_mul_by_generator,
    DecafPoint::GENERATOR * secret_decaf_scalar()
);

probe!(
    montgomery_mul,
    &MontgomeryPoint(public_bytes::<U56>().0) * &secret_scalar()
);
probe!(
    x448_unchecked,
    x448::x448_unchecked(secret_bytes::<U56>().0, public_bytes::<U56>().0)
);
probe!(x448_public_key, PublicKey::from(&static_secret()));
probe!(
    x448_diffie_hellman,
    PublicKey::from_bytes_unchecked(&public_bytes::<U56>())
        .map(|public_key| static_secret().diffie_hellman(&public_key))
);

probe!(signing_key_from_seed, signing_key());
probe!(sign_raw, signing_key().sign_raw(&public_bytes::<U64>()));
probe!(
    sign_ctx,
    signing_key().sign_ctx(&public_bytes::<U56>(), &public_bytes::<U64>())
);
probe!(
    sign_prehashed,
    signing_key().sign_prehashed(
        Some(&public_bytes::<U56>()),
        PreHasherXof::new(Shake256::default().chain(public_bytes::<U64>())),
    )
);

// TODO: BINSEC runs out of memory in `crypto-bigint`'s `jacobi_symbol`, which `is_square` calls.
// probe!(
//     edwards_map_to_curve,
//     Ed448::map_to_curve(secret_field_element())
// );
probe!(
    decaf_map_to_curve,
    Decaf448::map_to_curve(secret_field_element())
);
// probe!(
//     edwards_hash_to_curve,
//     Ed448::hash_from_bytes(&[&secret_bytes::<U64>()], &[DST])
// );
probe!(
    decaf_hash_to_curve,
    Decaf448::hash_from_bytes(&[&secret_bytes::<U64>()], &[DST])
);
