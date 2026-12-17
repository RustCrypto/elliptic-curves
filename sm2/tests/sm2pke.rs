#![cfg(all(feature = "getrandom", feature = "pke"))]

use elliptic_curve::{NonZeroScalar, common::getrandom::SysRng, ops::Reduce};
use hex_literal::hex;
use proptest::prelude::*;

use sm2::{
    FieldBytes, Scalar, Sm2,
    pke::{Cipher, DecryptingKey, Mode},
};

// private key bytes
const PRIVATE_KEY: [u8; 32] =
    hex!("3DDD2A3679BF6F1DFC3B49D3E99114718E48EC170EB4E4D3A82052DAB19E8B50");
const MSG: &[u8] = b"plaintext";

// starts with 04, ciphertext
const CIPHER: [u8; 106] = hex!(
    "041ed68db303f5bc6bce516d5a62e1cd16781d3007df6864d970a56d46a6cecca0e0d33bfc71e78c440ae6afeef1a18cce473b3e27002189a058ddadc9182c80a3f13be66476ba6ef66d95a7fb11f30de441b3b66d566e48348bd830e584e7ec37f9b704ef32eba9055c"
);
// asn.1: openssl pkeyutl -encrypt -pubin -in plaintext -inkey sm2.pub -out cipher
const ASN1_CIPHER: [u8; 116] = hex!(
    "307202206ba17ad462a75beeb2caf8a1282687ab7e2f248b776a481612d89425a519ce6002210083e1de8c57dae995137227839d3880eaf9fe82a885a750be29ebe58193c8e31a0420d513a555087c2b17a88dd62749435133d325a4afca675284c85d754ba35670f80409bd3a294a6d50184b37"
);

#[test]
fn decrypt_verify() {
    assert_eq!(
        DecryptingKey::new(
            NonZeroScalar::<Sm2>::try_from(PRIVATE_KEY.as_ref() as &[u8])
                .unwrap()
                .into()
        )
        .decrypt(&CIPHER)
        .unwrap(),
        MSG
    );
}

#[test]
#[cfg(feature = "der")]
fn decrypt_der_verify() {
    let dk = DecryptingKey::new_with_mode(
        NonZeroScalar::<Sm2>::try_from(PRIVATE_KEY.as_ref() as &[u8]).unwrap(),
        sm2::pke::Mode::C1C2C3,
    );
    assert_eq!(dk.decrypt_der(&ASN1_CIPHER).unwrap(), MSG);
}

#[test]
fn encrypt_uses_uncompressed_c1() {
    let dk = DecryptingKey::new(
        NonZeroScalar::<Sm2>::try_from(PRIVATE_KEY.as_ref() as &[u8])
            .unwrap()
            .into(),
    );
    let cipher_bytes = dk.encrypting_key().encrypt(&mut SysRng, MSG).unwrap();
    assert_eq!(cipher_bytes[0], 0x04);
    assert_eq!(cipher_bytes.len(), CIPHER.len());
    assert_eq!(dk.decrypt(&cipher_bytes).unwrap(), MSG);
}

#[test]
fn decrypt_cipher_with_buf_clears_output_when_c3_mismatches() {
    let dk = DecryptingKey::new(
        NonZeroScalar::<Sm2>::try_from(PRIVATE_KEY.as_ref() as &[u8])
            .unwrap()
            .into(),
    );
    let mut ciphertext = dk.encrypting_key().encrypt(&mut SysRng, MSG).unwrap();
    // C1C3C2 layout: uncompressed C1 (65 bytes), then the 32-byte C3 digest.
    assert_eq!(ciphertext[0], 0x04);
    ciphertext[65] ^= 0x01;

    let cipher = Cipher::<Sm2>::from_slice(&ciphertext, Mode::C1C3C2).unwrap();
    let mut buf = [0xff; MSG.len()];
    assert!(dk.decrypt_cipher_with_buf(&cipher, &mut buf).is_err());
    assert!(
        buf.iter().all(|&byte| byte == 0),
        "unverified plaintext left in buffer: {buf:?}"
    );
}

#[test]
fn encrypt_empty_message() {
    let dk = DecryptingKey::new(
        NonZeroScalar::<Sm2>::try_from(PRIVATE_KEY.as_ref() as &[u8])
            .unwrap()
            .into(),
    );
    assert!(dk.encrypting_key().encrypt(&mut SysRng, &[]).is_err());
}

#[test]
fn decrypt_rejects_empty_c2() {
    use elliptic_curve::{group::Group, sec1::ToSec1Point};
    use sm2::ProjectivePoint;
    use sm3::{Digest, Sm3};

    let dk = DecryptingKey::new(
        NonZeroScalar::<Sm2>::try_from(PRIVATE_KEY.as_ref() as &[u8])
            .unwrap()
            .into(),
    );

    // Build a C1C3C2 ciphertext for an empty message: klen = 0, so the KDF output `t`
    // is the empty (all-zero) bit string, which GB/T 32918.4 step B4 rejects.
    let k = Scalar::from(0x5eed_u64);
    let c1 = (ProjectivePoint::generator() * k).to_affine();
    let pb = ProjectivePoint::from(*dk.encrypting_key().as_affine());
    let x2y2 = (pb * k).to_affine().to_sec1_point(false);
    let c3 = Sm3::new()
        .chain_update(x2y2.x().unwrap())
        .chain_update(x2y2.y().unwrap())
        .finalize();

    let mut ciphertext = c1.to_sec1_point(false).as_bytes().to_vec();
    ciphertext.extend_from_slice(&c3);

    assert!(dk.decrypt(&ciphertext).is_err());
}

prop_compose! {
    fn decrypting_key()(bytes in any::<[u8; 32]>()) -> DecryptingKey {
        loop {
            let scalar = <Scalar as Reduce<FieldBytes>>::reduce(&bytes.into());
            if let Some(scalar) = Option::from(NonZeroScalar::new(scalar)) {
                return DecryptingKey::from_nonzero_scalar(scalar).unwrap();
            }
        }
    }
}

prop_compose! {
    fn decrypting_key_c1c2c3()(bytes in any::<[u8; 32]>()) -> DecryptingKey {
        loop {
            let scalar = <Scalar as Reduce<FieldBytes>>::reduce(&bytes.into());
            if let Some(scalar) = Option::from(NonZeroScalar::new(scalar)) {
                return DecryptingKey::new_with_mode(scalar, sm2::pke::Mode::C1C2C3);
            }
        }
    }
}

proptest! {
    #[test]
    #[cfg(feature = "der")]
    fn encrypt_and_decrypt_der(dk in decrypting_key()) {
        let ek = dk.encrypting_key();
        let cipher_bytes = ek.encrypt_der(&mut SysRng, MSG).unwrap();
        prop_assert!(dk.decrypt_der(&cipher_bytes).is_ok());
    }

    #[test]
    fn encrypt_and_decrypt(dk in decrypting_key()) {
        let ek = dk.encrypting_key();
        let cipher_bytes = ek.encrypt(&mut SysRng, MSG).unwrap();
        assert_eq!(dk.decrypt(&cipher_bytes).unwrap(), MSG);
    }

    #[test]
    fn encrypt_and_decrypt_mode(dk in decrypting_key_c1c2c3()) {
        let ek = dk.encrypting_key();
        let cipher_bytes = ek.encrypt(&mut SysRng, MSG).unwrap();
        assert_eq!(
            dk.decrypt(&cipher_bytes)
                .unwrap(),
            MSG
        );
    }
}
