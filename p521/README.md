# [RustCrypto]: NIST P-521 (secp521r1) elliptic curve

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]
[![Project Chat][chat-image]][chat-link]

Pure Rust implementation of the NIST P-521 (a.k.a. secp521r1) elliptic curve.

[Documentation][docs-link]

## 🚨WARNING: P-521 keys used with prehash signing may need to be rotated!

**Rotate a P-521 key before signing again if any signer used it with `ecdsa`
0.17.0-rc.23 or 0.17.0 to deterministically sign a prehash of 66 bytes or more,
or if you cannot rule out that use.**

**Keys used exclusively for ordinary P-521/SHA-512 signing can stay in use.**
`Signer::sign` hashes messages of any length to 64 bytes. The same guidance
applies if every prehash signed deterministically with the key was at most
65 bytes, including an unpadded SHA-512 digest passed to `sign_prehash`.

Check the resolved `ecdsa` version in `Cargo.lock` for each signer that shared
the key, including applications using `p521` 0.14.0. Applications on `p521` 0.14.0
can select the fix with `cargo update -p ecdsa --precise 0.17.1`.

The affected path includes `PrehashSigner::sign_prehash`,
`SigningKey::sign_prehash_recoverable`, and `DigestSigner` with a digest that
produces 66 bytes or more. Left-padding a SHA-512 digest to 66 bytes also
takes this path. Pass the original 64-byte digest to the prehash API.

On an affected version, an attacker who can obtain signatures on two specially
chosen long prehashes can force RFC 6979 nonce reuse and recover the key.
Constructing such a pair by choosing messages for a fixed cryptographic hash
would require two distinct digest outputs that RFC 6979 maps to the same nonce
input.

Across the upgrade, signing the same long prehash once with each version can
expose the key to anyone with both signatures and the prehash. For example,
this can happen with `DigestSigner` when the same key signs the same message
on both versions using SHAKE256 configured for 66 bytes of output. An old
signature on a specially chosen long prehash can also share a nonce with an
ordinary SHA-512 signature under the same key.

For keys requiring rotation, stop all old signers, update the resolved
`ecdsa` dependency to 0.17.1 or later, and resume signing with a fresh key.
Replace or revoke the old signing credential wherever it is trusted.

Fresh randomized signing avoids this deterministic nonce reuse. Old signatures
over long prehashes, including randomized signatures, can still fail
verification after the upgrade. See [the original report][p521-prehash].

## ⚠️ Security Warning

The elliptic curve arithmetic contained in this crate has never been
independently audited!

This crate has been designed with the goal of ensuring that secret-dependent
operations are performed in constant time (using the `subtle` crate and
constant-time formulas). However, it has not been thoroughly assessed to ensure
that generated assembly is constant time on common CPU architectures.

USE AT YOUR OWN RISK!

## Supported Algorithms

- [Elliptic Curve Diffie-Hellman (ECDH)][ECDH]: gated under the `ecdh` feature.
- [Elliptic Curve Digital Signature Algorithm (ECDSA)][ECDSA]: gated under the
  `ecdsa` feature.

## About P-521

NIST P-521 is a Weierstrass curve specified in [SP 800-186]:
Recommendations for Discrete Logarithm-based Cryptography:
Elliptic Curve Domain Parameters.

Also known as secp521r1 (SECG).

## License

All crates licensed under either of

 * [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
 * [MIT license](http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/p521?logo=rust
[crate-link]: https://crates.io/crates/p521
[docs-image]: https://docs.rs/p521/badge.svg
[docs-link]: https://docs.rs/p521/
[build-image]: https://github.com/RustCrypto/elliptic-curves/actions/workflows/p521.yml/badge.svg?branch=master&event=push
[build-link]: https://github.com/RustCrypto/elliptic-curves/actions/workflows/p521.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.87+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260040-elliptic-curves

[//]: # (links)

[RustCrypto]: https://github.com/rustcrypto/
[p521-prehash]: https://github.com/RustCrypto/signatures/issues/1450
[`elliptic-curve`]: https://github.com/RustCrypto/traits/tree/master/elliptic-curve
[ECDH]: https://en.wikipedia.org/wiki/Elliptic-curve_Diffie-Hellman
[ECDSA]: https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm
[SP 800-186]: https://csrc.nist.gov/publications/detail/sp/800-186/final
